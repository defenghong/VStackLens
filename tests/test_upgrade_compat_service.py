from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vstacklens.application.inspection_service import DesktopInspectionConfig, InspectionService
from vstacklens.application.paths import upgrade_compat_database_path
from vstacklens.application.upgrade_compat_service import UpgradeCompatConfig, UpgradeCompatService
from vstacklens.cli import build_parser
from vstacklens.db.connection import connect, init_db
from vstacklens.hcl.sources import VcgDataSource, VsanHclDataSource
from vstacklens.hcl.store import HclStore
from vstacklens.upgrade_compat.aliases import load_aliases, resolve_alias


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def small_builtin_hcl(monkeypatch, tmp_path):
    from vstacklens.application import upgrade_compat_service as module

    paths = {"vcg": FIXTURES / "vcg_real_slice.json", "vsan_hcl": FIXTURES / "vsan_real_hba330_slice.json"}
    manifest = tmp_path / "hcl-manifest.json"
    manifest.write_text(json.dumps({
        "sources": {source: {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for source, path in paths.items()},
    }), encoding="utf-8")
    monkeypatch.setattr(module, "bundled_builtin_hcl_manifest_path", lambda: manifest)
    monkeypatch.setattr(module, "bundled_builtin_hcl_path", paths.__getitem__)


class _Collector:
    def collect(self, *_args):
        return {
            "source": "vcenter",
            "collected_at": "2026-08-23T00:00:00+00:00",
            "collection_warnings": [],
            "host_records": [{"host": "esxi-01", "cluster": "vSAN", "smbios_model": "PowerEdge R740xd", "vsan_enabled": True}],
            "objects": [{
                "object_key": "hba-01", "object_name": "HBA330 Mini", "object_path": "esxi-01", "host": "esxi-01",
                "category": "controller", "model": "HBA330 Mini", "vid": "1000", "did": "0097", "svid": "1028", "ssid": "1f53",
                "driver_name": "lsi_msgpt3", "driver_version": "17.00.13.00-3vmw.803", "firmware_version": "16.17.01.00",
                "vsan_enabled": True, "vsan_architecture": "osa", "vsan_disk_layout": "all_flash", "controller_mode": "pass_through",
            }],
        }


class _ConnectionFailureCollector:
    def collect(self, *_args):
        return {"source": "vcenter", "objects": [], "collection_warnings": [{"status": "connection_failed", "error": "InvalidLogin"}]}


class _DatetimeHostCollector(_Collector):
    """Model the native pyVmomi BIOS release date returned from a host."""

    def collect(self, *_args):
        payload = super().collect(*_args)
        payload["host_records"][0]["bios_release_date"] = datetime(2026, 8, 27, tzinfo=timezone.utc)
        return payload


def _import_data(service: UpgradeCompatService, db: Path) -> None:
    service.import_hcl_data(db_path=db, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    service.import_hcl_data(db_path=db, source="vsan", file_path=FIXTURES / "vsan_real_hba330_slice.json")
    # The server fixture is a second VCG source file and is intentionally
    # ingested by the store to exercise the phase-eight server conclusion.
    with connect(db) as conn:
        HclStore(conn).ingest_source(VcgDataSource(FIXTURES / "vcg_server_real_slice.json"))


def _table_names(db_path: Path) -> set[str]:
    with sqlite3.connect(db_path) as conn:
        return {
            str(row[0])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        }


def test_isolated_database_uses_companion_path_and_copies_primary_schema_and_hcl(tmp_path: Path, small_builtin_hcl) -> None:
    primary = tmp_path / "inspection.db"
    compatibility = upgrade_compat_database_path(primary)
    service = UpgradeCompatService()
    service.import_hcl_data(db_path=primary, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")

    assert compatibility == tmp_path / "inspection-compat.db"
    service.ensure_isolated_database(compatibility, seed_database_path=primary)

    assert _table_names(compatibility) == _table_names(primary)
    with connect(compatibility) as conn:
        assert HclStore(conn).latest_data_version(source="vcg") is not None
        assert HclStore(conn).latest_data_version(source="vsan_hcl") is not None


def test_workspace_initialization_defers_compatibility_database_until_use(tmp_path: Path, small_builtin_hcl, monkeypatch) -> None:
    primary = tmp_path / "inspection.db"
    compatibility = upgrade_compat_database_path(primary)
    service = InspectionService(config_path=tmp_path / "desktop-config.json")
    service.save_config(DesktopInspectionConfig(
        db_path=primary,
        report_output_dir=tmp_path / "reports",
    ))

    checks = []
    check = service.upgrade_compat_service._database_is_healthy

    def trace(path):
        checks.append(path)
        return check(path)

    monkeypatch.setattr(service.upgrade_compat_service, "_database_is_healthy", trace)
    service.initialize_local_workspace()
    assert not compatibility.exists()
    assert not checks
    with connect(primary) as conn:
        assert HclStore(conn).latest_data_version(source="vcg") is None
        assert HclStore(conn).latest_data_version(source="vsan_hcl") is None
    status = service.upgrade_compat_data_status(compatibility, seed_database_path=primary)
    assert status["sources"]["vcg"]["available"] is True
    assert status["sources"]["vsan_hcl"]["available"] is True
    assert compatibility in checks
    checks.clear()

    service.initialize_local_workspace()
    assert not checks
    with sqlite3.connect(compatibility) as conn:
        conn.execute("PRAGMA user_version=17")
    service.upgrade_compat_data_status(compatibility, seed_database_path=primary)
    assert compatibility in checks


def test_compatibility_run_succeeds_while_primary_database_is_write_locked(tmp_path: Path, small_builtin_hcl) -> None:
    primary = tmp_path / "inspection.db"
    compatibility = upgrade_compat_database_path(primary)
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    init_db(primary)
    service.ensure_isolated_database(compatibility, seed_database_path=primary)

    primary_conn = sqlite3.connect(primary, timeout=1.0)
    try:
        primary_conn.execute("BEGIN EXCLUSIVE")
        result = service.run(UpgradeCompatConfig(
            collection_mode="vcenter", target_release="ESXi 8.0 U3", db_path=compatibility,
            report_dir=tmp_path / "reports", vcenter_host="vc.example", username="readonly", password="secret",
        ))
    finally:
        primary_conn.rollback()
        primary_conn.close()

    assert result.html_path and result.html_path.exists()
    with connect(primary) as conn:
        assert conn.execute("SELECT COUNT(*) FROM upgrade_compat_runs").fetchone()[0] == 0
    with connect(compatibility) as conn:
        assert conn.execute("SELECT COUNT(*) FROM upgrade_compat_runs").fetchone()[0] == 1


def test_failed_two_source_update_keeps_active_compatibility_database(tmp_path: Path) -> None:
    db = tmp_path / "compat.db"
    source_dir = tmp_path / "hcl-update"
    source_dir.mkdir()
    (source_dir / "vcg-bundle.json").write_bytes((FIXTURES / "vcg_real_slice.json").read_bytes())
    (source_dir / "vsan-all.json").write_text("not-json", encoding="utf-8")
    service = UpgradeCompatService()
    service.import_hcl_data(db_path=db, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    before = db.read_bytes()

    with pytest.raises(Exception):
        service.import_hcl_data(db_path=db, source="both", file_path=source_dir)

    assert db.read_bytes() == before
    with connect(db) as conn:
        assert HclStore(conn).latest_data_version(source="vcg") is not None
        assert HclStore(conn).latest_data_version(source="vsan_hcl") is None


def test_corrupt_compatibility_database_is_quarantined_and_rebuilt_without_primary_changes(tmp_path: Path, small_builtin_hcl) -> None:
    primary = tmp_path / "inspection.db"
    compatibility = upgrade_compat_database_path(primary)
    service = UpgradeCompatService()
    service.import_hcl_data(db_path=primary, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    primary_before = primary.read_bytes()
    service.ensure_isolated_database(compatibility, seed_database_path=primary)
    compatibility.write_bytes(b"not a sqlite database")

    desktop = InspectionService(config_path=tmp_path / "config.json", upgrade_compat_service=service)
    desktop.save_config(DesktopInspectionConfig(db_path=primary, report_output_dir=tmp_path / "reports"))
    desktop.initialize_local_workspace()
    assert compatibility.read_bytes() == b"not a sqlite database"
    assert not list(tmp_path.glob("inspection-compat.db.corrupt-*"))

    status = desktop.upgrade_compat_data_status(compatibility, seed_database_path=primary)

    assert primary.read_bytes() == primary_before
    assert list(tmp_path.glob("inspection-compat.db.corrupt-*"))
    assert status["baseline"]["verified"] is True
    assert status["sources"]["vcg"]["available"] is True
    assert status["sources"]["vsan_hcl"]["available"] is True


def test_data_status_distinguishes_three_missing_source_states(tmp_path: Path) -> None:
    service = UpgradeCompatService()
    db = tmp_path / "compat.db"
    assert "不能进行任何" in service.hcl_data_status(db)["message"]
    service.import_hcl_data(db_path=db, source="vsan", file_path=FIXTURES / "vsan_real_hba330_slice.json")
    assert "普通网卡" in service.hcl_data_status(db)["message"]
    db2 = tmp_path / "compat-vcg.db"
    service.import_hcl_data(db_path=db2, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    assert "vSAN 专项兼容性不可用" in service.hcl_data_status(db2)["message"]


def test_local_import_is_idempotent_and_status_is_traceable(tmp_path: Path) -> None:
    service = UpgradeCompatService()
    db = tmp_path / "compat.db"
    first = service.import_hcl_data(db_path=db, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    second = service.import_hcl_data(db_path=db, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    assert first == second
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM hcl_data_versions WHERE source = 'vcg'").fetchone()[0] == 1
    status = service.hcl_data_status(db)["sources"]["vcg"]
    assert status["data_version_id"] == first["vcg"]
    assert status["record_count"] > 0


def test_supported_upgrade_releases_are_newest_first(tmp_path: Path) -> None:
    service = UpgradeCompatService()
    db = tmp_path / "compat.db"
    service.import_hcl_data(db_path=db, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    service.import_hcl_data(db_path=db, source="vsan", file_path=FIXTURES / "vsan_real_hba330_slice.json")
    assert service.supported_releases(db) == ["ESXi 9.1", "ESXi 9.0", "ESXi 8.0 U3"]


def test_service_generates_independent_reports_and_persists_run(tmp_path: Path) -> None:
    db = tmp_path / "compat.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    _import_data(service, db)
    result = service.run(UpgradeCompatConfig(
        collection_mode="vcenter", target_release="ESXi 8.0 U3", vsan_check_mode="auto", customer_name="测试客户",
        report_title="升级检查", report_dir=tmp_path / "reports", db_path=db, vcenter_host="vc.example", username="readonly", password="secret",
    ))
    assert result.html_path and result.html_path.exists()
    assert result.docx_path is None
    assert result.pdf_path.is_file() and result.pdf_path.stem == result.html_path.stem
    assert '<script src=' not in result.html_path.read_text('utf-8')
    payload = (result.report_dir / "data" / "customer_report_payload.json").read_text(encoding="utf-8")
    report_html = result.html_path.read_text(encoding="utf-8")
    assert 'VMware 兼容性列表' in report_html and 'vSAN 兼容性列表' in report_html
    assert '主机分组' in report_html and '设备明细' in report_html
    assert "SERVER_CERTIFIED" in payload
    with connect(db) as conn:
        row = conn.execute("SELECT vcg_data_version_id, vsan_data_version_id, run_status FROM upgrade_compat_runs WHERE run_id = ?", (result.run_id,)).fetchone()
        assert row[0] and row[1] and row[2] == "success"
        assert conn.execute("SELECT COUNT(*) FROM upgrade_compat_reports WHERE run_id = ?", (result.run_id,)).fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM reports WHERE report_id LIKE 'ucrep_%'").fetchone()[0] == 0


def test_real_host_datetime_serializes_into_customer_report_payload(tmp_path: Path) -> None:
    """Keep pyVmomi's native datetime on the host report serialization path."""
    db = tmp_path / "compat.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _DatetimeHostCollector())
    _import_data(service, db)
    result = service.run(UpgradeCompatConfig(
        collection_mode="vcenter", target_release="ESXi 8.0 U3", report_dir=tmp_path / "reports", db_path=db,
        vcenter_host="vc.example", username="readonly", password="secret", alias_path=tmp_path / "aliases.yaml",
    ))
    payload = json.loads((result.report_dir / "data" / "customer_report_payload.json").read_text(encoding="utf-8"))
    assert payload["server_results"][0]["host_context"]["bios_release_date"] == "2026-08-27T00:00:00+00:00"


def test_real_hcl_datasource_metadata_serializes_the_complete_run_payload(tmp_path: Path) -> None:
    """Exercise local source metadata, report JSON, and run summary JSON as production does."""
    db = tmp_path / "compat.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    vcg_source = VcgDataSource(FIXTURES / "vcg_real_slice.json")
    vsan_source = VsanHclDataSource(FIXTURES / "vsan_real_hba330_slice.json")
    assert isinstance(vcg_source.metadata().downloaded_at, str)
    assert isinstance(vsan_source.metadata().downloaded_at, str)
    _import_data(service, db)
    result = service.run(UpgradeCompatConfig(
        collection_mode="vcenter", target_release="ESXi 8.0 U3", report_dir=tmp_path / "reports", db_path=db,
        vcenter_host="vc.example", username="readonly", password="secret",
    ))
    assert result.html_path is not None
    report_payload = json.loads((result.report_dir / "data" / "customer_report_payload.json").read_text(encoding="utf-8"))
    assert set(report_payload) == {"metadata", "data_versions", "summary", "device_results", "server_results", "collection_warnings"}
    assert all(isinstance(source["downloaded_at"], str) for source in report_payload["data_versions"].values())
    assert result.docx_path is None
    assert report_payload["data_versions"]["vcg"]["downloaded_at"][:10] in result.html_path.read_text(encoding="utf-8")
    with connect(db) as conn:
        summary_json = conn.execute("SELECT summary_json FROM upgrade_compat_runs WHERE run_id = ?", (result.run_id,)).fetchone()[0]
    run_payload = json.loads(summary_json)
    assert set(run_payload) == {"summary", "data_versions", "collection_warnings", "timings_seconds"}


def test_config_validation_rejects_missing_or_invalid_mode_data(tmp_path: Path) -> None:
    service = UpgradeCompatService()
    db = tmp_path / "compat.db"
    _import_data(service, db)
    cfg = UpgradeCompatConfig(collection_mode="vcenter", target_release="ESXi 9.9", db_path=db)
    assert any("目标版本" in item for item in service.validate_config(cfg))
    bundle_cfg = UpgradeCompatConfig(collection_mode="support_bundle", target_release="ESXi 8.0 U3", db_path=db)
    assert any("support bundle" in item for item in service.validate_config(bundle_cfg))


def test_vcenter_and_bundle_paths_share_the_same_evaluation_contract(tmp_path: Path) -> None:
    db = tmp_path / "compat.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    _import_data(service, db)
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(b"fixture")
    common = dict(target_release="ESXi 8.0 U3", report_dir=tmp_path / "reports", db_path=db)
    direct = service.run(UpgradeCompatConfig(collection_mode="vcenter", vcenter_host="vc", username="offline-session-user-912", password="offline-session-secret-963", **common))
    offline = service.run(UpgradeCompatConfig(collection_mode="support_bundle", bundle_path=bundle, **common))
    assert [item["matches"] for item in direct.device_results] == [item["matches"] for item in offline.device_results]
    assert [item["vsan"] for item in direct.device_results] == [item["vsan"] for item in offline.device_results]


def test_connection_failure_returns_diagnostic_instead_of_crashing(tmp_path: Path) -> None:
    db = tmp_path / "compat.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _ConnectionFailureCollector())
    _import_data(service, db)
    result = service.run(UpgradeCompatConfig(collection_mode='vcenter', target_release='ESXi 8.0 U3', db_path=db,
                        vcenter_host='vc', username='offline-session-user-912', password='offline-session-secret-963'))
    assert result.connection_diagnostic and "无法连接" in result.connection_diagnostic
    with connect(db) as conn:
        assert conn.execute("SELECT run_status FROM upgrade_compat_runs WHERE run_id = ?", (result.run_id,)).fetchone()[0] == "connection_diagnostic"


def test_run_can_be_cancelled_and_does_not_create_reports(tmp_path: Path) -> None:
    db = tmp_path / "compat.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    _import_data(service, db)
    result = service.run(
        UpgradeCompatConfig(collection_mode="vcenter", target_release="ESXi 8.0 U3", db_path=db, vcenter_host="vc", username="offline-session-user-912", password="offline-session-secret-963"),
        cancel_requested=lambda: True,
    )
    assert result.cancelled is True
    assert result.html_path is None and result.docx_path is None
    with connect(db) as conn:
        assert conn.execute("SELECT run_status FROM upgrade_compat_runs WHERE run_id = ?", (result.run_id,)).fetchone()[0] == "cancelled"


def test_report_center_lists_only_upgrade_compat_html_reports(tmp_path: Path) -> None:
    db = tmp_path / "inspection.db"
    compat_db = upgrade_compat_database_path(db)
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    init_db(db)
    _import_data(service, compat_db)
    service.run(UpgradeCompatConfig(
        collection_mode="vcenter", target_release="ESXi 8.0 U3", db_path=compat_db, report_dir=tmp_path / "reports",
        vcenter_host="vc", username="offline-session-user-912", password="offline-session-secret-963",
    ))
    items = InspectionService().list_report_packages(db, report_root=tmp_path / "reports", compat_db_path=compat_db)
    upgrade_items = [item for item in items if item.report_type.startswith("升级兼容性")]
    assert {item.report_type for item in upgrade_items} == {"升级兼容性报告"}
    assert all(set(item.available_formats) == {"HTML", "PDF"} for item in upgrade_items)
    assert all(item.score == "不适用" and "独立升级兼容性检查" in item.history_summary for item in upgrade_items)


def test_unimported_source_is_reported_as_store_unavailable_not_unknown_device(tmp_path: Path) -> None:
    db = tmp_path / "vcg-only.db"
    service = UpgradeCompatService(collector_factory=lambda _cfg: _Collector())
    service.import_hcl_data(db_path=db, source="vcg", file_path=FIXTURES / "vcg_real_slice.json")
    result = service.run(UpgradeCompatConfig(collection_mode='vcenter', target_release='ESXi 8.0 U3', db_path=db,
                        vcenter_host='vc', username='offline-session-user-912', password='offline-session-secret-963',
                        report_dir=tmp_path / 'reports'))
    assert result.device_results[0]["matches"]["vsan_hcl"]["status"] == "PLUGIN_STORE_UNAVAILABLE"
    assert result.device_results[0]["vsan"]["status"] == "PLUGIN_STORE_UNAVAILABLE"


def test_alias_table_is_empty_by_default_and_bad_input_degrades(tmp_path: Path) -> None:
    aliases, warnings = load_aliases(UpgradeCompatConfig().normalized().alias_path)
    assert aliases == [] and warnings == []
    bad = tmp_path / "aliases.yaml"
    bad.write_text("aliases: not-a-list", encoding="utf-8")
    aliases, warnings = load_aliases(bad)
    assert aliases == [] and warnings
    usable = tmp_path / "usable.yaml"
    usable.write_text("aliases:\n  - collected_model: PART-1\n    hcl_model: Confirmed Model\n    source: vsan_hcl\n    category: ssd\n", encoding="utf-8")
    aliases, warnings = load_aliases(usable)
    assert not warnings
    assert resolve_alias(aliases, "part-1", source="vsan_hcl", category="ssd") is not None


def test_cli_new_commands_do_not_accept_plaintext_upgrade_password() -> None:
    parser = build_parser()
    args = parser.parse_args(["hcl-data-status", "--db", "x.db"])
    assert args.command == "hcl-data-status"
    args = parser.parse_args(["run-upgrade-compat", "--db", "x.db", "--target-release", "ESXi 8.0 U3", "--support-bundle", "bundle.zip"])
    assert args.support_bundle == "bundle.zip"
    with pytest.raises(SystemExit):
        parser.parse_args(["run-upgrade-compat", "--db", "x.db", "--target-release", "ESXi 8.0 U3", "--support-bundle", "bundle.zip", "--password", "secret"])
