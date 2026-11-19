from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from vstacklens.application import deep_desktop
from vstacklens.application.desktop_deliveries import read_deliveries, write_delivery
from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.upgrade_compat_service import (
    UpgradeCompatConfig, UpgradeCompatService, upgrade_catalog_environment,
)
from vstacklens.db.connection import connect, init_db


def test_deep_freezes_standard_customer_short_alias_and_duplicate_without_rewriting_legacy(tmp_path, monkeypatch):
    class FixedDate(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 11, 5, 14, 30, tzinfo=tz)

    monkeypatch.setattr(deep_desktop, "datetime", FixedDate)
    db = tmp_path / "test.db"
    identity = {"customer_name": "", "environment_display_name": "旧别名（vc.invalid）", "report_name": "标准任务"}
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE inspection_runs(run_id, vcenter_id, asset_summary_json)")
        conn.execute("INSERT INTO inspection_runs VALUES('r','a',?)", (json.dumps({"report_identity": identity}),))
    req = SimpleNamespace(db_path=db, report_root=tmp_path, environment_id="a", standard_run_id="r")
    base = {"customer_name": "", "environment_name": "生产VC", "host": "vc.invalid", "port": 443}
    root = tmp_path / "deep" / "a"
    original = root / "deep-legacy"
    original.mkdir(parents=True)
    old_html = original / "index.html"
    old_html.write_text("历史", encoding="utf-8")
    old_json = write_delivery(original, {
        "environment_id": "a", "standard_run_id": "r", "kind": "deep", "title": "旧报告名",
        "formats": {"HTML": str(old_html)}, "customer_name": "旧客户", "environment_name": "旧环境",
    })
    original_bytes = old_json.read_bytes()
    titles = []
    for suffix in ("a", "b"):
        folder = root / deep_desktop._deep_report_title(req, base, FixedDate.now().astimezone())
        folder.mkdir()
        html = folder / "index.html"
        html.write_text("固定正文", encoding="utf-8")
        deep_desktop._publish_deep_delivery(req, base, folder, "完成", {"formats": {"HTML": html}})
        saved = json.loads((folder / "desktop-task.json").read_text(encoding="utf-8"))
        titles.append(saved["title"])
        assert saved["customer_name"] == ""
        assert html.read_text(encoding="utf-8") == "固定正文"
    assert titles == ["虚拟化巡检报告-生产VC（深度）-20261105-1430", "虚拟化巡检报告-生产VC（深度）-20261105-1430-2"]
    displayed, _, _ = read_deliveries(tmp_path, db, "a")
    assert {item.title for item in displayed} == {*titles, "旧报告名"}
    assert old_json.read_bytes() == original_bytes


def test_upgrade_uses_alias_only_for_same_endpoint_and_never_borrows_it_for_a_bundle():
    archive = SimpleNamespace(host="example.invalid", port=8443, name="生产VC")
    assert upgrade_catalog_environment("vcenter", "EXAMPLE.invalid:8443", archive) == "生产VC"
    assert upgrade_catalog_environment("vcenter", "example.invalid", archive) == "example.invalid"
    assert upgrade_catalog_environment("vcenter", "other.invalid:8443", archive) == "other.invalid:8443"
    assert upgrade_catalog_environment("support_bundle", "example.invalid:8443", archive) is None
    archive.name = archive.host
    assert upgrade_catalog_environment("vcenter", "example.invalid:8443", archive) == "example.invalid:8443"


def test_upgrade_catalog_reserves_names_and_keeps_legacy_metadata_and_report_files(tmp_path):
    db = tmp_path / "local.db"
    init_db(db)
    versions = {"vcg": {"data_version_id": None}, "vsan_hcl": {"data_version_id": None}}
    stamp = "2026-11-05T14:30:00"
    service = UpgradeCompatService()
    titles = []
    path_by_title = {}
    for run, mode in (("first", "vcenter"), ("next", "vcenter"), ("offline", "support_bundle")):
        cfg = UpgradeCompatConfig(
            db_path=db, customer_name="示例客户", report_title="保持原正文", vcenter_host="vc.invalid", target_release="8.0",
            collection_mode=mode, catalog_environment="生产VC" if mode == "vcenter" else None,
        )
        service._insert_run(cfg, run, stamp, versions)
        folder = tmp_path / run
        folder.mkdir()
        html = folder / "index.html"
        html.write_text("保持原正文", encoding="utf-8")
        result = SimpleNamespace(
            run_id=run, html_path=html, summary={}, data_versions=versions, collection_warnings=[], timings_seconds={},
        )
        service._finish_run(db, result, "success", None)
        with closing(connect(db)) as conn:
            name, stored_path, heading = conn.execute(
                "SELECT rep.report_name,rep.file_path,run.report_title FROM upgrade_compat_reports rep"
                " JOIN upgrade_compat_runs run ON run.run_id=rep.run_id WHERE run.run_id=?", (run,)
            ).fetchone()
        assert stored_path == str(html) and heading == name
        assert html.read_text(encoding="utf-8") == "保持原正文"
        titles.append(name)
        path_by_title[name] = html
    assert titles == ['示例客户虚拟化巡检-生产VC（兼容性）-20261105-1430',
                      '示例客户虚拟化巡检-生产VC（兼容性）-20261105-1430-2', '示例客户虚拟化巡检-离线环境（兼容性）-20261105-1430']
    with closing(connect(db)) as conn:
        displayed = InspectionService._upgrade_compat_report_items(InspectionService.__new__(InspectionService), conn)
    observed = {item.title: item.report_path for item in displayed}
    assert observed == path_by_title
