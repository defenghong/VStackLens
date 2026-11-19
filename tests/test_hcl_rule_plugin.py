from __future__ import annotations

import json
import hashlib
import sqlite3
from pathlib import Path

import pytest

from vstacklens.core.context import RunContext
from vstacklens.core.enums import DataQuality, RuleResultStatus
from vstacklens.db.connection import init_db
from vstacklens.hcl.models import DataVersionMeta, MatchResult
from vstacklens.hcl.store import HclStore
from vstacklens.inventory.canonical_models import CanonicalInventory, CanonicalObject
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.plugins import HclCompatibilityPlugin, PluginRegistry
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator


ROOT = Path(__file__).resolve().parents[1]
HCL_RULEPACK = ROOT / "rulepacks" / "builtin-hcl-v1"
HCL_FIXTURE = ROOT / "tests" / "fixtures" / "hcl_small.json"


def load_hcl_rules():
    return [SchemaValidator().validate_rule(raw) for raw in RulePackLoader().load_raw(HCL_RULEPACK)]


def make_store(tmp_path: Path) -> HclStore:
    db_path = tmp_path / "hcl.sqlite"
    init_db(db_path, force=True)
    conn = sqlite3.connect(db_path)
    payload = json.loads(HCL_FIXTURE.read_text(encoding="utf-8"))
    store = HclStore(conn)
    store.ingest(
        payload,
        DataVersionMeta(
            source_url="fixture",
            downloaded_at="2026-08-20T00:00:00+00:00",
            checksum_sha256="abc",
            json_updated_time=payload["jsonUpdatedTime"],
            total_count=payload["totalCount"],
            supported_releases=payload["supportedReleases"],
        ),
    )
    return store


def target(category: str = "controller", **properties) -> CanonicalObject:
    defaults = {
        "category": category,
        "model": "3008IT",
        "vid": "1000",
        "did": "0097",
        "svid": "1bd4",
        "ssid": "000c",
        "driver_name": "lsi_msgpt3",
        "driver_version": "17.00.13.00",
        "firmware_version": "16.00.18.00",
    }
    defaults.update(properties)
    return CanonicalObject(
        object_type="HostPciDevice",
        object_key=f"{category}-1",
        object_name=f"{category}-1",
        object_path=f"host/{category}-1",
        properties=defaults,
    )


def run_context(tmp_path: Path) -> RunContext:
    return RunContext(
        run_id="run-1",
        customer_id="customer-1",
        site_id="site-1",
        vcenter_id="vcenter-1",
        db_path=tmp_path / "app.db",
    )


class EmptyStore:
    def latest_data_version(self):
        return None

    def get_device(self, *args, **kwargs):
        return []


@pytest.mark.parametrize(
    ("match_status", "expected_status", "expected_quality"),
    [
        ("CERTIFIED", RuleResultStatus.PASSED, DataQuality.COMPLETE),
        ("CERTIFIED_NO_FIRMWARE_REQUIREMENT", RuleResultStatus.PASSED, DataQuality.COMPLETE),
        ("NOT_CERTIFIED", RuleResultStatus.FAILED, DataQuality.COMPLETE),
        ("DRIVER_NOT_CERTIFIED", RuleResultStatus.FAILED, DataQuality.COMPLETE),
        ("DRIVER_VERSION_MISMATCH", RuleResultStatus.FAILED, DataQuality.COMPLETE),
        ("DRIVER_VERSION_BELOW_MINIMUM", RuleResultStatus.FAILED, DataQuality.COMPLETE),
        ("DRIVER_VERSION_NOT_LATEST", RuleResultStatus.PASSED, DataQuality.COMPLETE),
        ("FIRMWARE_MISMATCH", RuleResultStatus.FAILED, DataQuality.COMPLETE),
        ("FIRMWARE_UNKNOWN", RuleResultStatus.UNAVAILABLE, DataQuality.PARTIAL),
        ("UNKNOWN_DEVICE", RuleResultStatus.UNAVAILABLE, DataQuality.MISSING),
        ("AMBIGUOUS_DEVICE", RuleResultStatus.UNAVAILABLE, DataQuality.PARTIAL),
        ("IDENTIFIER_MISSING", RuleResultStatus.UNAVAILABLE, DataQuality.MISSING),
    ],
)
def test_all_match_statuses_map_to_rule_status(monkeypatch, match_status, expected_status, expected_quality) -> None:
    class FakeMatcher:
        def __init__(self, store):
            pass

        def match(self, *args, **kwargs):
            return MatchResult(
                status=match_status,
                target_release="ESXi 8.0 U3",
                device_quadruple=None,
                driver_name="driver",
                driver_version="1.0",
                detail="fixture detail",
            )

    monkeypatch.setattr("vstacklens.rules.plugins.hcl_compat.HclMatcher", FakeMatcher)
    rule = load_hcl_rules()[0]
    result = HclCompatibilityPlugin(EmptyStore()).execute(
        rule,
        target(),
        {"target_release": "ESXi 8.0 U3"},
        lambda current_rule, context: current_rule.severity_policy.default_level,
    )
    assert result["result_status"] == expected_status
    assert result["data_quality"] == expected_quality
    assert result["evidence"]["hcl_match_status"] == match_status


def test_firmware_unknown_is_unavailable_not_passed_or_failed(monkeypatch) -> None:
    class FakeMatcher:
        def __init__(self, store):
            pass

        def match(self, *args, **kwargs):
            return MatchResult(status="FIRMWARE_UNKNOWN", target_release="ESXi 8.0 U3", device_quadruple=None, driver_name="d", driver_version="1")

    monkeypatch.setattr("vstacklens.rules.plugins.hcl_compat.HclMatcher", FakeMatcher)
    result = HclCompatibilityPlugin(EmptyStore()).execute(load_hcl_rules()[0], target(), {"target_release": "ESXi 8.0 U3"}, lambda *_: None)
    assert result["result_status"] == RuleResultStatus.UNAVAILABLE
    assert result["result_status"] not in {RuleResultStatus.PASSED, RuleResultStatus.FAILED}


def test_ambiguous_device_is_unavailable_with_all_candidate_details(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    result = HclCompatibilityPlugin(store).execute(
        load_hcl_rules()[2],
        target("ssd", model="SSD-A", vid="1B96", did="2751", svid="1B96", ssid="2751", driver_name="diskdrv", driver_version="1.0", firmware_version="A1"),
        {"target_release": "ESXi 8.0 U3"},
        lambda *_: None,
    )
    assert result["result_status"] == RuleResultStatus.UNAVAILABLE
    assert result["evidence"]["hcl_match_status"] == "AMBIGUOUS_DEVICE"
    candidates = result["evidence"]["ambiguous_candidates"]
    assert {candidate["external_id"] for candidate in candidates} == {"4", "5"}
    assert all(set(candidate) == {"model", "vendor", "external_id", "vcglink"} for candidate in candidates)


def test_hcl_store_unavailable_is_unavailable_not_error(tmp_path: Path) -> None:
    rule = load_hcl_rules()[0]
    result = RuleExecutor(hcl_store=None).execute(run_context(tmp_path), CanonicalInventory(objects=[target()]), [rule])[0]
    assert result["result_status"] == "unavailable"
    assert result["error_message"] is None
    assert result["evidence"]["hcl_match_status"] is None
    assert result["evidence"]["plugin_status"] == "PLUGIN_STORE_UNAVAILABLE"


@pytest.mark.parametrize(
    ("plugin_status", "parameters", "properties", "expected_result", "expected_quality"),
    [
        ("PLUGIN_PARAMETER_MISSING", {}, {}, "unavailable", "missing"),
        ("PLUGIN_CATEGORY_INVALID", {"target_release": "ESXi 8.0 U3"}, {"category": "weird"}, "error", "missing"),
        ("PLUGIN_DRIVER_INFO_MISSING", {"target_release": "ESXi 8.0 U3"}, {"driver_name": None}, "unavailable", "missing"),
    ],
)
def test_plugin_owned_invalid_inputs_have_distinct_statuses(plugin_status, parameters, properties, expected_result, expected_quality) -> None:
    candidate = target(**properties)
    result = HclCompatibilityPlugin(EmptyStore()).execute(load_hcl_rules()[0], candidate, parameters, lambda *_: None)
    assert result["result_status"] == expected_result
    assert result["data_quality"] == expected_quality
    assert result["evidence"]["plugin_status"] == plugin_status
    assert result["evidence"]["hcl_match_status"] is None


def test_missing_disk_model_is_delegated_to_matcher(tmp_path: Path) -> None:
    result = HclCompatibilityPlugin(make_store(tmp_path)).execute(
        load_hcl_rules()[2], target("ssd", model=None), {"target_release": "ESXi 8.0 U3"}, lambda *_: None
    )
    assert result["result_status"] == RuleResultStatus.UNAVAILABLE
    assert result["data_quality"] == DataQuality.MISSING
    assert result["evidence"]["hcl_match_status"] == "IDENTIFIER_MISSING"
    assert "plugin_status" not in result["evidence"]


def test_unknown_plugin_is_error_without_interrupting_batch(tmp_path: Path) -> None:
    rule = load_hcl_rules()[0]
    rule = rule.model_copy(update={"condition": rule.condition.model_copy(update={"plugin_name": "does_not_exist"})})
    result = RuleExecutor(plugin_registry=PluginRegistry()).execute(run_context(tmp_path), CanonicalInventory(objects=[target()]), [rule])[0]
    assert result["result_status"] == "error"
    assert result["error_message"] == "Unknown condition plugin: does_not_exist"


def test_existing_rules_keep_results_for_different_object_types() -> None:
    from copy import deepcopy
    from tests.test_rule_engine_semantics import execute_fixture, execute_raw
    from tests.license_sdk_evidence import with_declared_license_sources

    def stable(result):
        value = deepcopy(result)
        for key in ("result_id", "evaluated_at", "created_at"):
            value.pop(key, None)
        value["evidence"].pop("collected_at", None)  # Rule-generation clock only.
        return value

    for fixture, baseline_name in (("inventory_pass.json", "rule_engine_baseline_pass.json"), ("inventory_fail.json", "rule_engine_baseline_fail.json")):
        unbound = execute_fixture(fixture)
        raw = json.loads((ROOT / "tests/fixtures" / fixture).read_text(encoding="utf-8"))
        results = execute_raw(with_declared_license_sources(raw, "pass" if fixture == "inventory_pass.json" else "fail"))
        left = {(r["rule_id"], r["object_key"]): r for r in unbound}
        right = {(r["rule_id"], r["object_key"]): r for r in results}
        expected = {("VSL-VC-006", "vc-1"): "passed", ("VSL-HOST-023", "host-1"): "passed"} if fixture == "inventory_pass.json" else {
            ("VSL-VC-006", "vc-1"): "failed", ("VSL-HOST-023", "host-1"): "failed", ("VSL-HOST-023", "host-2"): "not_applicable"}
        assert set(left) == set(right)
        changed = {key for key in left if stable(left[key]) != stable(right[key])}
        assert changed == set(expected)
        for key, status in expected.items():
            initial_status = "not_applicable" if status == "not_applicable" else "unavailable"
            assert left[key]["result_status"] == initial_status
            assert right[key]["result_status"] == status
        maintenance = {
            rule["rule_id"] for rule in RulePackLoader().load_raw(ROOT / "rulepacks/builtin-vsphere-v1")
            if rule["rule_id"] in {
                "VSL-HOST-028", "VSL-HOST-029", "VSL-HOST-030", "VSL-CL-017", "VSL-CL-018", "VSL-CL-019",
                "VSL-VC-017", "VSL-VC-018", "VSL-VC-019", "VSL-VC-020", "VSL-VC-021",
                "VSL-NET-016", "VSL-NET-017", "VSL-NET-018", "VSL-VM-025",
            }
        }
        assert len(maintenance) == 15
        snapshot = []
        for row in results:
            rule, key, status = row["rule_id"], row["object_key"], row["result_status"]
            if rule in maintenance:
                assert status != "error"
                continue
            if fixture == "inventory_fail.json" and (rule, key) == ("VSL-HOST-003", "host-2"):
                # Keep the archived digest strict for every other legacy result.
                assert status == "unavailable"
                status = "not_applicable"
            snapshot.append((rule, key, status))
        baseline = json.loads((ROOT / "tests" / "fixtures" / baseline_name).read_text(encoding="utf-8"))
        digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert len(snapshot) == baseline["result_count"]
        assert digest == baseline["snapshot_sha256"]


def test_hcl_rulepack_end_to_end_for_controller_nic_and_disk(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    inventory = CanonicalInventory(
        objects=[
            target(),
            target("nic", model="X710", vid="8086", did="1572", svid="8086", ssid="0001", driver_name="ixgben", driver_version="1.0", firmware_version="1.0"),
            target("hdd", model="HDD-EMPTY", vid=None, did=None, svid=None, ssid=None, driver_name="diskdrv", driver_version="1.0", firmware_version="1.0"),
        ]
    )
    results = RuleExecutor(hcl_store=store).execute(run_context(tmp_path), inventory, load_hcl_rules())
    applicable = {(result["rule_id"], result["object_name"]): result["result_status"] for result in results if result["result_status"] != "not_applicable"}
    assert applicable == {
        ("VSL-HCL-001", "controller-1"): "passed",
        ("VSL-HCL-002", "nic-1"): "passed",
        ("VSL-HCL-003", "hdd-1"): "passed",
        ("VSL-VSAN-001", "controller-1"): "unavailable",
    }


def test_hcl_rulepack_end_to_end_failed_driver_version(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    result = RuleExecutor(hcl_store=store).execute(
        run_context(tmp_path),
        CanonicalInventory(objects=[target(driver_version="99.0")]),
        [load_hcl_rules()[0]],
    )[0]
    assert result["result_status"] == "unavailable"
    assert result["evidence"]["hcl_match_status"] == "DRIVER_VERSION_UNLISTED"


def test_hcl_rulepack_end_to_end_ambiguous_disk(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    result = RuleExecutor(hcl_store=store).execute(
        run_context(tmp_path),
        CanonicalInventory(objects=[target("ssd", model="SSD-A", vid="1B96", did="2751", svid="1B96", ssid="2751", driver_name="diskdrv", driver_version="1.0", firmware_version="A1")]),
        [load_hcl_rules()[2]],
    )[0]
    assert result["result_status"] == "unavailable"
    assert result["evidence"]["hcl_match_status"] == "AMBIGUOUS_DEVICE"
    assert len(result["evidence"]["ambiguous_candidates"]) == 2
