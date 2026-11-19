from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from vstacklens.collection.vsan_collector import enrich_drive_types
from vstacklens.core.context import RunContext
from vstacklens.core.enums import DataQuality, RuleResultStatus
from vstacklens.db.connection import init_db
from vstacklens.hcl.sources import VcgDataSource, VsanHclDataSource
from vstacklens.hcl.store import HclStore
from vstacklens.inventory.canonical_models import CanonicalInventory, CanonicalObject
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator
from vstacklens.upgrade_compat.server import match_server_model
from vstacklens.upgrade_compat.vsan import (
    VsanContext,
    cluster_vsan_context,
    controller_mode_from_drive_type,
    evaluate_vsan_compatibility,
    parse_vsan_support,
    status_mapping,
    vsan_disk_layout,
)


ROOT = Path(__file__).parent


def store_with_hba(tmp_path: Path) -> HclStore:
    db = tmp_path / "phase6.sqlite"
    init_db(db, force=True)
    store = HclStore(sqlite3.connect(db))
    store.ingest_source(VcgDataSource(ROOT / "fixtures" / "vcg_real_slice.json"))
    store.ingest_source(VcgDataSource(ROOT / "fixtures" / "vcg_server_real_slice.json"))
    store.ingest_source(VsanHclDataSource(ROOT / "fixtures" / "vsan_real_hba330_slice.json"))
    return store


def hba_kwargs(context: VsanContext, **overrides):
    values = {
        "quadruple": ("1000", "0097", "1028", "1f53"), "model": "HBA330 Mini", "category": "controller",
        "driver_name": "lsi_msgpt3", "driver_version": "17.00.13.00", "firmware_version": "16.17.01.00",
        "target_release": "ESXi 8.0 U3", "context": context, "check_mode": "auto", "queue_depth_min": 256,
    }
    values.update(overrides)
    return values


def test_vsan_esa_three_state_does_not_coerce_null_to_osa() -> None:
    assert cluster_vsan_context({"Enabled": False, "VsanEsaEnabled": None}, []).vsan_architecture is None
    assert cluster_vsan_context({"Enabled": True, "VsanEsaEnabled": False}, []).vsan_architecture == "osa"
    assert cluster_vsan_context({"Enabled": True, "VsanEsaEnabled": True}, []).vsan_architecture == "esa"


def test_real_vsan_disks_are_all_flash_and_ignore_non_vsan_boss_disk() -> None:
    data = json.loads((ROOT / "fixtures" / "vsan_phase6_real_slice.json").read_text(encoding="utf-8"))
    disks = data["clusters"][1]["vsanStorage"]
    assert vsan_disk_layout(disks) == "all_flash"
    assert vsan_disk_layout(disks + [{"IsSSD": False, "IsCapacityTier": None}]) == "all_flash"
    assert vsan_disk_layout([{"IsSSD": True, "IsCapacityTier": True}, {"IsSSD": False, "IsCapacityTier": True}]) == "hybrid"
    assert vsan_disk_layout([]) is None


def test_real_drive_types_override_legacy_model_heuristic() -> None:
    data = json.loads((ROOT / "fixtures" / "vsan_phase6_real_slice.json").read_text(encoding="utf-8"))
    devices = data["storageCoreDevices"]
    assert controller_mode_from_drive_type(devices[0]["DriveType"]) == "raid"
    assert controller_mode_from_drive_type(devices[1]["DriveType"]) == "pass_through"
    assert controller_mode_from_drive_type(devices[2]["DriveType"]) == "raid"
    records = enrich_drive_types([{"model": "PERC H330 Mini"}, {"model": "MK1001TRKB"}], devices)
    assert [record["drive_type"] for record in records] == ["logical", "physical"]


def test_vsan_queue_depth_and_mode_results_are_independent_and_yaml_driven(tmp_path: Path) -> None:
    store = store_with_hba(tmp_path)
    context = VsanContext(True, "osa", "all_flash", "pass_through")
    assert evaluate_vsan_compatibility(store, **hba_kwargs(context)).status == "VSAN_CERTIFIED"
    assert evaluate_vsan_compatibility(store, **hba_kwargs(context, queue_depth_min=10000)).status == "VSAN_QUEUE_DEPTH_LOW"
    assert evaluate_vsan_compatibility(store, **hba_kwargs(VsanContext(True, "osa", "hybrid", "pass_through"))).status == "VSAN_MODE_MISMATCH"
    assert evaluate_vsan_compatibility(store, **hba_kwargs(VsanContext(True, "osa", "all_flash", "raid"))).status == "VSAN_MODE_MISMATCH"


def test_vsan_support_parser_and_mode_switches(tmp_path: Path) -> None:
    assert parse_vsan_support("All Flash:Pass-Through").recognized
    assert parse_vsan_support("All Flash:RAID 0").controller_mode == "raid"
    assert parse_vsan_support("Hybrid:Pass-Through").disk_layout == "hybrid"
    assert not parse_vsan_support("RoCE v2").recognized
    assert not parse_vsan_support("vSAN ESA").recognized
    assert not parse_vsan_support("vendor format").recognized
    store = store_with_hba(tmp_path)
    unknown = VsanContext(None, None, None, None)
    assert evaluate_vsan_compatibility(store, **hba_kwargs(unknown, check_mode="auto")).status == "VSAN_CONTEXT_UNKNOWN"
    assert evaluate_vsan_compatibility(store, **hba_kwargs(unknown, check_mode="force")).status == "VSAN_CONTEXT_UNKNOWN"
    assert evaluate_vsan_compatibility(store, **hba_kwargs(unknown, check_mode="skip")).status == "VSAN_NOT_APPLICABLE"


def test_vsan_unknown_queue_and_unparseable_support_are_unavailable(tmp_path: Path) -> None:
    db = tmp_path / "unknowns.sqlite"
    init_db(db, force=True)
    store = HclStore(sqlite3.connect(db))
    payload = {
        "supportedReleases": ["ESXi 8.0 U3"],
        "data": {"controller": [{"id": "unknown", "model": "Test HBA", "vendor": "Test", "vid": "1000", "did": "0097", "svid": "1028", "ssid": "1f53", "releases": {"ESXi 8.0 U3": {"lsi_msgpt3": {"17.00.13.00": {"vsanSupport": ["vendor format"], "firmwares": [{"firmware": "16.17.01.00"}]}}}}}]},
    }
    path = tmp_path / "unknowns.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    store.ingest_source(VsanHclDataSource(path))
    context = VsanContext(True, "osa", "all_flash", "pass_through")
    assert evaluate_vsan_compatibility(store, **hba_kwargs(context, model="Test HBA")).status == "VSAN_QUEUE_DEPTH_UNKNOWN"
    payload["data"]["controller"][0]["releases"]["ESXi 8.0 U3"]["lsi_msgpt3"]["17.00.13.00"]["queueDepth"] = "256"
    path.write_text(json.dumps(payload), encoding="utf-8")
    db2 = tmp_path / "unknowns-supported.sqlite"
    init_db(db2, force=True)
    supported = HclStore(sqlite3.connect(db2))
    supported.ingest_source(VsanHclDataSource(path))
    result = evaluate_vsan_compatibility(supported, **hba_kwargs(context, model="Test HBA"))
    assert result.status == "VSAN_CONTEXT_UNKNOWN"
    assert result.requirements[0].raw == "vendor format"


@pytest.mark.parametrize("status, expected", [
    ("VSAN_NOT_APPLICABLE", RuleResultStatus.NOT_APPLICABLE), ("VSAN_CERTIFIED", RuleResultStatus.PASSED),
    ("VSAN_NOT_IN_HCL", RuleResultStatus.UNAVAILABLE), ("VSAN_QUEUE_DEPTH_LOW", RuleResultStatus.FAILED),
    ("VSAN_QUEUE_DEPTH_UNKNOWN", RuleResultStatus.UNAVAILABLE), ("VSAN_MODE_MISMATCH", RuleResultStatus.FAILED),
    ("VSAN_CONTEXT_UNKNOWN", RuleResultStatus.UNAVAILABLE),
])
def test_vsan_status_mapping(status, expected) -> None:
    actual, _quality = status_mapping(status)
    assert actual == expected
    assert not (status == "VSAN_NOT_IN_HCL" and actual == RuleResultStatus.FAILED)


def test_server_real_model_matches_use_consistent_exact_candidates(tmp_path: Path) -> None:
    store = store_with_hba(tmp_path)
    assert match_server_model(store, "PowerEdge R730xd", "ESXi 8.0 U3").status == "SERVER_NOT_CERTIFIED"
    assert match_server_model(store, "PowerEdge R740xd", "ESXi 8.0 U3").status == "SERVER_CERTIFIED"
    assert match_server_model(store, "Unknown model", "ESXi 8.0 U3").status == "SERVER_UNKNOWN_MODEL"


def test_server_model_keeps_ambiguity_when_exact_candidate_conclusions_conflict(tmp_path: Path) -> None:
    db = tmp_path / "conflict.sqlite"
    init_db(db, force=True)
    payload = {
        "releases": [{"releaseVersion": "ESXi 8.0 U3"}],
        "iodevices": [],
        "server": [
            {"productId": 1, "modelName": "Exact Server", "SMBiosModel": ["Exact Server"], "vcgLink": "https://example.test/server/1", "supportedReleases": [{"releaseVersion": "ESXi 8.0 U3", "certFeatures": [{"bios": "1"}]}]},
            {"productId": 2, "modelName": "Exact Server", "SMBiosModel": ["Exact Server"], "vcgLink": "https://example.test/server/2", "supportedReleases": [{"releaseVersion": "ESXi 7.0 U3", "certFeatures": [{"bios": "1"}]}]},
        ],
    }
    fixture = tmp_path / "server.json"
    fixture.write_text(json.dumps(payload), encoding="utf-8")
    with sqlite3.connect(db) as conn:
        HclStore(conn).ingest_source(VcgDataSource(fixture))
        result = match_server_model(HclStore(conn), "Exact Server", "ESXi 8.0 U3")
    assert result.status == "SERVER_MODEL_AMBIGUOUS"
    assert set(result.candidate_links) == {"https://example.test/server/1", "https://example.test/server/2"}


def test_stage_six_plugins_take_yaml_parameters(tmp_path: Path) -> None:
    store = store_with_hba(tmp_path)
    rules = [SchemaValidator().validate_rule(raw) for raw in RulePackLoader().load_raw(Path("rulepacks/builtin-hcl-v1"))]
    vsan_rule = next(rule for rule in rules if rule.rule_id == "VSL-VSAN-001")
    target = CanonicalObject(object_type="HostPciDevice", object_key="hba", object_name="HBA330", object_path="cluster/vSAN", properties={"category": "controller", "vid": "1000", "did": "0097", "svid": "1028", "ssid": "1f53", "driver_name": "lsi_msgpt3", "driver_version": "17.00.13.00", "firmware_version": "16.17.01.00", "vsan_enabled": True, "vsan_architecture": "osa", "vsan_disk_layout": "all_flash", "controller_mode": "pass_through"})
    run = RunContext(run_id="p6", customer_id="c", site_id="s", vcenter_id="v", db_path=tmp_path / "app.db")
    assert RuleExecutor(hcl_store=store).execute(run, CanonicalInventory(objects=[target]), [vsan_rule])[0]["result_status"] == "passed"
    changed = vsan_rule.model_copy(update={"parameters": {**vsan_rule.parameters, "queue_depth_min": {"type": "integer", "default": 10000}}})
    assert RuleExecutor(hcl_store=store).execute(run, CanonicalInventory(objects=[target]), [changed])[0]["result_status"] == "failed"


def test_host_normalizer_produces_server_target() -> None:
    inventory = InventoryNormalizer().normalize_host_records([{"host": "esxi-03", "cluster": "vSAN", "smbios_model": "PowerEdge R740xd", "vsan_enabled": True}])
    assert inventory.objects[0].object_type == "HostSystem"
    assert inventory.objects[0].properties["smbios_model"] == "PowerEdge R740xd"
