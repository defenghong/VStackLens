from __future__ import annotations

import json
import sqlite3
import gzip
from pathlib import Path
from types import SimpleNamespace as NS

from vstacklens.collection.pci_collector import PyVmomiPciCollector
from vstacklens.core.context import RunContext
from vstacklens.db.connection import init_db
from vstacklens.hcl.matcher import HclMatcher
from vstacklens.hcl.downloader import download_vcg_bundle
from vstacklens.hcl.sources import VcgDataSource, VsanHclDataSource
from vstacklens.hcl.store import HclStore, _normalize_model
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator


ROOT = Path(__file__).parent / "fixtures"
QUAD_UPPER = ("1000", "0097", "1028", "1F53")


def store_with_real_slices(tmp_path: Path) -> HclStore:
    db = tmp_path / "hcl.sqlite"
    init_db(db, force=True)
    store = HclStore(sqlite3.connect(db))
    store.ingest_source(VcgDataSource(ROOT / "vcg_real_slice.json"))
    store.ingest_source(VsanHclDataSource(ROOT / "vsan_real_hba330_slice.json"))
    return store


def test_latest_versions_match_new_driver_and_preserve_old_rows(tmp_path, monkeypatch):
    # Freeze the import time to exercise deterministic ordering for imports in the same clock tick.
    monkeypatch.setattr("vstacklens.hcl.store.utc_now_iso", lambda: "2026-11-07T00:00:00+00:00")
    db = tmp_path / "versions.sqlite"
    init_db(db, force=True)
    with sqlite3.connect(db) as conn:
        store = HclStore(conn)
        old = json.loads((ROOT / "vcg_real_slice.json").read_text(encoding="utf-8"))
        old_id = store.ingest(old, source="vcg")
        vsan_id = store.ingest_source(VsanHclDataSource(ROOT / "vsan_real_hba330_slice.json"))
        new = json.loads(json.dumps(old))
        release = next(item for item in new["iodevices"][0]["supportedReleases"] if item["releaseVersion"] == "ESXi 8.0 U3")
        release["certFeatures"].append({"driverName": "lsi_msgpt3", "driverVersion": "99.0", "firmware": "99.0"})
        new_id = store.ingest(new, source="vcg")
        assert new_id != old_id
        assert store.ingest(old, source="vcg") == old_id
        assert store.latest_data_version(source="vcg")["data_version_id"] == new_id
        assert HclMatcher(store).match(QUAD_UPPER, "ESXi 8.0 U3", "lsi_msgpt3", "99.0", "99.0", source="vcg").status == "CERTIFIED"
        assert {row["data_version_id"] for row in store.get_device(QUAD_UPPER)} == {new_id, vsan_id}
        assert {row["data_version_id"] for row in store.get_server_models(new["server"][0]["modelName"])} == {new_id}
        assert conn.execute("SELECT count(*) FROM hcl_devices WHERE data_version_id = ?", (old_id,)).fetchone()[0] > 0


def test_vcg_local_file_parses_missing_release_ids_and_server(tmp_path: Path) -> None:
    store = store_with_real_slices(tmp_path)
    assert store.supported_releases(source="vcg") == ["ESXi 9.1", "ESXi 9.0", "ESXi 8.0 U3"]
    server = store.get_device(("", "", "", ""), category="server", source="vcg")
    assert len(server) == 1
    assert store.release_rows(server[0]["hcl_device_id"], "ESXi 8.0 U3")[0]["driver_name"] == "bios"


def test_vcg_ssid_normalizes_and_keeps_independent_source_results(tmp_path: Path) -> None:
    store = store_with_real_slices(tmp_path)
    assert len(store.get_device(QUAD_UPPER, category="controller", source="vcg")) == 1
    assert len(store.get_device(QUAD_UPPER, category="controller", source="vsan_hcl")) == 1
    results = HclMatcher(store).match_sources(QUAD_UPPER, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00-3vmw.803", "16.17.01.00", category="controller")
    assert results.by_source["vcg"].status == "CERTIFIED_NO_FIRMWARE_REQUIREMENT"
    assert results.by_source["vsan_hcl"].status == "CERTIFIED"


def test_real_hba330_collect_normalize_plugin_and_dual_source_match(tmp_path: Path) -> None:
    class Esxcli:
        def execute(self, command, arguments):
            values = {
                "storage.san.sas.list": [NS(DeviceName="vmhba0", DriverName="lsi_msgpt3", DriverVersion="17.00.13.00", FirmwareVersion="16.00.11.00 - Firmware Package Version: 16.17.01.00", ModelDescription="LSISAS3008 - 1000:97:1028:1f53")],
                "storage.san.fc.list": [],
                "storage.core.adapter.list": [NS(HBAName="vmhba0", Description="LSISAS3008 (0000:3b:00.0)", Driver="lsi_msgpt3")],
                "network.nic.list": [],
                "software.vib.list": [],
            }
            return values[command]

    host = NS(
        name="esxi-03",
        hardware=NS(pciDevice=[NS(id="0000:3b:00.0", classId=0x0100, vendorId=4096, deviceId=151, subVendorId=4136, subDeviceId=8019, deviceName="HBA330 Mini")]),
        config=NS(network=NS(pnic=[]), storageDevice=NS(scsiLun=[], hostBusAdapter=[NS(model="HBA330 Mini", driver="lsi_msgpt3")])),
        configManager=NS(kernelModuleSystem=NS(QueryModules=lambda: [NS(name="lsi_msgpt3", version="17.00.13.00")])),
    )
    records = PyVmomiPciCollector("vc", "u", "p", esxcli_provider=lambda _host: Esxcli())._host_devices(host, "now")
    inventory = InventoryNormalizer().normalize_pci_records(records, source="vcenter")
    target = inventory.objects[0]
    assert target.properties["firmware_version"] == "16.17.01.00"
    assert (target.properties["vid"], target.properties["did"], target.properties["svid"], target.properties["ssid"]) == ("1000", "0097", "1028", "1f53")

    store = store_with_real_slices(tmp_path)
    sources = HclMatcher(store).match_sources(("1000", "0097", "1028", "1f53"), "ESXi 8.0 U3", target.properties["driver_name"], target.properties["driver_version"], target.properties["firmware_version"], category="controller")
    assert sources.by_source["vsan_hcl"].status == "CERTIFIED"
    rule = next(SchemaValidator().validate_rule(raw) for raw in RulePackLoader().load_raw(Path("rulepacks/builtin-hcl-v1")) if raw["rule_id"] == "VSL-HCL-001")
    run = RunContext(run_id="phase5", customer_id="c", site_id="s", vcenter_id="v", db_path=tmp_path / "app.db")
    result = RuleExecutor(hcl_store=store).execute(run, inventory, [rule])[0]
    # Both VCG candidates certify the observed driver and firmware combination,
    # so candidate convergence returns a deterministic pass without weakening
    # the firmware-pair check used for each individual candidate.
    assert (result["result_status"], result["evidence"]["hcl_match_status"]) == ("passed", "CERTIFIED")


def test_vcg_firmware_empty_na_and_trimmed_values(tmp_path: Path) -> None:
    store = store_with_real_slices(tmp_path)
    matcher = HclMatcher(store)
    assert matcher.match(QUAD_UPPER, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00-3vmw", "anything", category="controller", source="vcg").status == "CERTIFIED_NO_FIRMWARE_REQUIREMENT"
    assert matcher.match(QUAD_UPPER, "ESXi 9.0", "lsi_msgpt3", "17.00.13.00-3vmw", "anything", category="controller", source="vcg").status == "CERTIFIED_NO_FIRMWARE_REQUIREMENT"
    assert matcher.match(QUAD_UPPER, "ESXi 9.1", "lsi_msgpt3", "17.00.13.00-4vmw", "27.125.10.00", category="controller", source="vcg").status == "CERTIFIED"


def test_source_absence_does_not_affect_other_source(tmp_path: Path) -> None:
    db = tmp_path / "vcg-only.sqlite"
    init_db(db, force=True)
    store = HclStore(sqlite3.connect(db))
    store.ingest_source(VcgDataSource(ROOT / "vcg_real_slice.json"))
    result = HclMatcher(store).match_sources(QUAD_UPPER, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00-3vmw", "anything", category="controller")
    assert result.by_source["vcg"].status == "CERTIFIED_NO_FIRMWARE_REQUIREMENT"
    assert result.by_source["vsan_hcl"].status == "UNKNOWN_DEVICE"


def test_model_normalization_is_precomputed_at_ingest(tmp_path: Path) -> None:
    store = store_with_real_slices(tmp_path)
    row = store.get_device(QUAD_UPPER, category="controller", source="vcg")[0]
    assert row["model_normalized"] == _normalize_model(row["model"])
    assert "hajq" not in Path(__file__).parents[1].joinpath("src/vstacklens/hcl/store.py").read_text(encoding="utf-8")


def test_vsan_queue_depth_and_support_are_retained(tmp_path: Path) -> None:
    store = store_with_real_slices(tmp_path)
    row = store.get_device(QUAD_UPPER, category="controller", source="vsan_hcl")[0]
    release = store.release_rows(row["hcl_device_id"], "ESXi 8.0 U3")[0]
    assert release["queue_depth"] == "9460"
    assert json.loads(release["vsan_support_json"]) == ["All Flash:Pass-Through"]


def test_vcg_online_downloader_uses_transient_credentials_only(monkeypatch) -> None:
    payload = json.loads((ROOT / "vcg_real_slice.json").read_text(encoding="utf-8"))

    class Response:
        def __init__(self, body: bytes): self.body = body
        def read(self): return self.body
        def __enter__(self): return self
        def __exit__(self, *_): return False

    def opener(request, timeout):
        return Response(json.dumps({"access_token": "test-token"}).encode() if request.full_url.endswith("tokens") else gzip.compress(json.dumps(payload).encode()))

    loaded, metadata = download_vcg_bundle("client", "secret", opener=opener)
    assert loaded["iodevices"][0]["productId"] == 38053
    assert metadata.source == "vcg"
