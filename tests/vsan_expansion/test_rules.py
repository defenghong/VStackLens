from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from vstacklens.vsan_expansion.checks import cluster_checks, host_checks
from vstacklens.vsan_expansion.checks.rules import entitlement, supported, select_esxi_license, assess_esxi_license
from vstacklens.vsan_expansion.fixtures import SCENARIOS, example_plan, load_scene
from vstacklens.vsan_expansion.planning import network_template, validate_plan


def batch3_snapshot(name="sample-original.json"):
    import json
    from pathlib import Path
    from vstacklens.vsan_expansion.model import Snapshot
    return Snapshot.from_dict(json.loads((Path(__file__).parent / "fixtures_batch3" / name).read_text(encoding="utf-8-sig")))


def test_n01_original_archive_does_not_prove_new_host_license_from_used_eight():
    from vstacklens.vsan_expansion.checks.rules import assigned_esxi_license_id
    from vstacklens.vsan_expansion.readers.archive import normalize_assignments
    s = batch3_snapshot()
    assert next(row for row in s.get("vc.licenses") if row["product"] == "esxi")["used"] == 8
    assert not assigned_esxi_license_id(s)
    assert not normalize_assignments(s).get("new.ownership").get("esxi_license_id")


@pytest.mark.parametrize("proof", ["new_record", "host_record", "assigned_entity_ids"])
def test_n01_explicit_assignment_proof_passes_without_extra_confirmation(proof):
    from vstacklens.vsan_expansion.checks.rules import assigned_esxi_license_id
    from vstacklens.vsan_expansion.readers.archive import normalize_assignments
    from vstacklens.vsan_expansion.planning import build_plan
    s = batch3_snapshot()
    row = next(row for row in s.get("vc.licenses") if row["product"] == "esxi")
    if proof == "new_record":
        s.put("new.esxi_license", {**row, "assigned": True, "entity_id": "host-224"}, "fake exact new-host assignment")
    elif proof == "host_record":
        s.put("host.host-224.esxi_license", row, "fake exact host-224 assignment")
    else:
        row["assigned_entity_ids"] = ["host-224"]
    migrated = normalize_assignments(s)
    assert assigned_esxi_license_id(migrated) == row["id"]
    assert migrated.get("new.ownership")["esxi_license_id"] == row["id"]
    plan = build_plan(migrated)
    assert plan["license_id"] == row["id"]
    h14 = next(f for f in host_checks(migrated, network_template(migrated)) if f.code == "H-14")
    p09 = next(f for f in validate_plan(migrated, plan) if f.code == "P-09")
    assert h14.grade == p09.grade == "pass"
    assert not h14.unavailable and not p09.unavailable
    assert "已分配相同许可" in h14.current


def test_n02_same_sku_unknown_remaining_is_selectable_and_explicit_confirmation():
    from vstacklens.vsan_expansion.planning import build_plan
    s = batch3_snapshot()
    p = build_plan(s)
    assert p["license_id"]
    fs = {f.code: f for f in cluster_checks(s) + host_checks(s, network_template(s)) + validate_plan(s, p)}
    for code in ("C-13", "H-14", "P-09"):
        assert fs[code].grade == "confirm" and fs[code].label == "需确认"
        assert "许可剩余量读不到，请在 vCenter 许可页核实" in fs[code].current
    assert all(row["remaining"] is None for row in s.get("vc.licenses"))


def test_n01_wrong_or_unassigned_entity_record_is_not_new_host_proof():
    from vstacklens.vsan_expansion.checks.rules import assigned_esxi_license_id
    s = batch3_snapshot()
    row = next(row for row in s.get("vc.licenses") if row["product"] == "esxi")
    s.put("new.esxi_license", {**row, "assigned": True, "entity_id": "host-other"}, "fake mismatched entity")
    assert not assigned_esxi_license_id(s)
    s.put("new.esxi_license", {**row, "assigned": False, "entity_id": "host-224"}, "fake unassigned entity")
    assert not assigned_esxi_license_id(s)


def test_n03_only_exact_hcl_db_test_is_downgraded_not_stats_or_other_hcl():
    from vstacklens.vsan_expansion.checks.rules import assess_health
    hcl = {"id": "com.vmware.vsan.health.test.hcldbuptodate", "name": "vSAN HCL DB up-to-date", "status": "red"}
    assert not assess_health({"overall": "red", "tests": [hcl]})["blocked"]
    assert assess_health({"overall": "red", "tests": [hcl]})["confirm"]
    assert assess_health({"overall": "red", "tests": [hcl, {"id": "com.vmware.vsan.health.test.masterexist", "name": "Stats primary election", "status": "red"}]})["blocked"]
    assert assess_health({"overall": "red", "tests": [{"id": "com.vmware.vsan.health.test.controlleronhcl", "name": "controller HCL", "status": "red"}]})["blocked"]
    assert assess_health({"overall": "red", "tests": [{"id": "other", "name": "vSAN HCL DB up-to-date", "status": "red"}]})["blocked"]


def test_n03_original_sample_only_stats_blocks_green_derivative_has_no_blocking_red():
    from vstacklens.vsan_expansion.checks.rules import assess_health
    original, derived = batch3_snapshot(), batch3_snapshot("sample-stats-green.json")
    a, b = assess_health(original.get("cluster.health")), assess_health(derived.get("cluster.health"))
    assert [row["name"] for row in a["blocking_tests"]] == ["Stats primary election"]
    assert a["hcl_outdated"] and a["blocked"]
    assert b["hcl_outdated"] and b["confirm"] and not b["blocked"]


def results(snapshot):
    return {f.code: f for f in cluster_checks(snapshot) + host_checks(snapshot, network_template(snapshot))}


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenes_match_declared_exact_grades(name):
    s = load_scene(name)
    findings = list(results(s).values()) + validate_plan(s, example_plan(s))
    assert {f.code for f in findings if f.grade == "block"} == set(s.origin["expected_block_codes"])
    assert {f.code for f in findings if f.grade == "confirm"} == set(s.origin["expected_confirm_codes"])
    assert {f.code for f in findings if f.unavailable} == set(s.origin["expected_unavailable_codes"])
    assert {f.code for f in findings if f.code.startswith("C-")} == {f"C-{i:02d}" for i in range(1, 18)}
    assert {f.code for f in findings if f.code.startswith("H-")} == {f"H-{i:02d}" for i in range(1, 17)}
    assert all(f.requirement and f.impact and f.remedy and f.evidence for f in findings)


@pytest.mark.parametrize("version,expected", [("6.7.0", False), ("7.0.0", True), ("7.0.3", True), ("8.0", True), ("8.0.3", True), ("8.0.3.1", True), ("8.0.3k", True), ("8.0.4", False), ("8.1.0", False), ("9.0.0", False), ("8.0.foo", False), (None, False)])
def test_supported_versions(version, expected):
    assert supported(version) is expected


@pytest.mark.parametrize("key,code", [("cluster.identity", "C-01"), ("vc.about", "C-02"), ("new.connection", "H-01"), ("new.ownership", "H-02"), ("new.identity", "H-03"), ("new.vsan", "H-04"), ("new.disks", "H-09")])
def test_missing_critical_evidence_blocks(key, code):
    s = load_scene("standard")
    s.failed(key, ["fake source"], "NoPermission", "无法读取")
    f = results(s)[code]
    assert f.grade == "block" and f.unavailable
    assert f.evidence[key]["error"] == "NoPermission"


@pytest.mark.parametrize("key,code", [("cluster.health", "C-04"), ("cluster.partition", "C-05"), ("cluster.objects", "C-06"), ("cluster.resync", "C-07"), ("cluster.disks", "C-08"), ("cluster.capacity", "C-09"), ("cluster.vlcm", "C-11"), ("cluster.vsan_license", "C-13"), ("cluster.ha", "C-14"), ("cluster.alarms", "C-15"), ("new.drivers", "H-08"), ("new.base", "H-10"), ("new.base", "H-11")])
def test_missing_optional_evidence_requires_confirmation(key, code):
    s = load_scene("standard")
    s.failed(key, ["fake source"], "Unsupported")
    f = results(s)[code]
    assert f.grade == "confirm" and f.unavailable


@pytest.mark.parametrize("field", ["vxrail", "stretched", "two_node", "esa"])
def test_unsupported_cluster_types_block(field):
    s = load_scene("standard")
    s.get("cluster.identity")[field] = True
    f = results(s)["C-01"]
    assert f.grade == "block"
    assert "不支持" in f.current


@pytest.mark.parametrize("mutate,code,grade", [
    (lambda s: s.get("cluster.identity").update(vsan_enabled=False), "C-01", "block"),
    (lambda s: s.get("host.host-12.identity").update(version="9.0.0"), "C-02", "block"),
    (lambda s: s.get("host.host-12.identity").update(build="other"), "C-02", "confirm"),
    (lambda s: s.get("host.host-12.identity").update(build=None), "C-02", "block"),
    (lambda s: s.get("host.host-12.runtime").update(connection_state="notResponding"), "C-03", "block"),
    (lambda s: s.get("host.host-12.runtime").update(maintenance=True), "C-03", "confirm"),
    (lambda s: s.get("cluster.health")["tests"][0].update(status="red"), "C-04", "block"),
    (lambda s: s.get("cluster.health")["tests"][0].update(status="yellow"), "C-04", "confirm"),
    (lambda s: s.get("cluster.health").update(generated_at=(datetime.now(UTC)-timedelta(hours=25)).isoformat()), "C-04", "confirm"),
    (lambda s: s.get("cluster.partition").update(partitioned=True), "C-05", "block"),
    (lambda s: s.get("cluster.objects")["categories"].update(inaccessible=1), "C-06", "block"),
    (lambda s: s.get("cluster.objects")["categories"].update(reduced_availability=1), "C-06", "block"),
    (lambda s: s.get("cluster.resync").update(count=1, bytes=100), "C-07", "block"),
    (lambda s: s.get("cluster.disks")["issues"].append("Permanent Device Loss"), "C-08", "block"),
    (lambda s: s.get("cluster.capacity").update(used_percent=80), "C-09", "confirm"),
    (lambda s: s.get("cluster.capacity").update(used_percent=79.99), "C-09", "pass"),
    (lambda s: (s.get("cluster.settings").update(evc=None), s.get("new.identity").update(cpu_model="different generation")), "C-10", "confirm"),
    (lambda s: s.get("cluster.vlcm").update(enabled=True), "C-11", "confirm"),
    (lambda s: (s.get("cluster.settings").update(encryption=True), s.put("cluster.kms", {"healthy": False}, "KMS cached health")), "C-12", "block"),
    (lambda s: s.get("cluster.settings").update(data_efficiency="compression"), "C-12", "confirm"),
    (lambda s: s.get("cluster.vsan_license").update(remaining=1), "C-13", "block"),
    (lambda s: s.get("cluster.vsan_license").update(evaluation=True), "C-13", "confirm"),
    (lambda s: s.get("cluster.ha")["issues"].append("HA configuration failed"), "C-14", "confirm"),
    (lambda s: s.get("cluster.alarms").append({"status": "red", "name": "Host alarm", "object": "host-11", "time": "2026-11-12"}), "C-15", "confirm"),
    (lambda s: s.get("cluster.settings").update(auto_claim=True), "C-16", "confirm"),
    (lambda s: s.get("cluster.settings").update(fault_domains=[{"name": "Rack-A"}]), "C-17", "confirm"),
    (lambda s: s.get("new.connection").update(connected=False), "H-01", "block"),
    (lambda s: s.get("new.connection").clear(), "H-01", "block"),
    (lambda s: s.get("new.ownership").update(owner="other"), "H-02", "block"),
    (lambda s: s.get("new.ownership").update(owner="this", location="other_cluster", cluster_vm_count=1), "H-02", "block"),
    (lambda s: s.get("new.ownership").update(owner="this", location="other_cluster", cluster_vm_count=0), "H-02", "confirm"),
    (lambda s: s.get("new.identity").update(version="7.0.3"), "H-03", "block"),
    (lambda s: s.get("new.identity").update(build=None), "H-03", "block"),
    (lambda s: (s.get("vc.about").update(version="8.0.2"), s.get("new.identity").update(version="8.0.3")), "H-03", "block"),
    (lambda s: s.get("new.vsan").update(member=True), "H-04", "block"),
    (lambda s: s.get("new.identity").update(cpu_vendor="AuthenticAMD"), "H-05", "block"),
    (lambda s: s.get("new.cpu_features").update(evc_compatible=False), "H-05", "block"),
    (lambda s: s.get("new.cpu_features").update(evc_compatible=None), "H-05", "confirm"),
    (lambda s: s.get("new.runtime").update(lockdown="lockdownStrict"), "H-06", "block"),
    (lambda s: s.get("new.network")["pnics"][2].update(link_up=False), "H-07", "block"),
    (lambda s: s.get("new.network")["pnics"][2].update(switch="busy-switch"), "H-07", "block"),
    (lambda s: s.get("new.network")["pnics"][2].update(speed_mbps=1000), "H-07", "confirm"),
    (lambda s: s.get("new.drivers")["hbas"][0].update(firmware="different"), "H-08", "confirm"),
    (lambda s: s.get("new.disks")[0].update(eligible=False, partitions=True), "H-09", "confirm"),
    (lambda s: s.get("new.disks")[0].update(partitions=None), "H-09", "block"),
    (lambda s: s.get("new.base").update(ntpd_running=False), "H-10", "confirm"),
    (lambda s: s.put("new.time", (datetime.now(UTC)+timedelta(seconds=61)).isoformat(), "host clock"), "H-10", "confirm"),
    (lambda s: s.get("new.base").update(hostname="localhost"), "H-11", "confirm"),
    (lambda s: s.get("new.runtime")["vms"].append("local-vm"), "H-12", "confirm"),
    (lambda s: s.get("vc.licenses").clear(), "H-14", "block"),
    (lambda s: s.get("new.network")["vmks"][0].update(ip="203.0.113.11"), "H-15", "confirm"),
    (lambda s: s.get("new.identity").update(memory_bytes=256*1024**3), "H-16", "confirm"),
])
def test_policy_cases(mutate, code, grade):
    s = load_scene("standard")
    mutate(s)
    assert results(s)[code].grade == grade


def test_driver_comparison_ignores_device_number_and_order():
    s = load_scene("standard")
    s.get("new.drivers")["nics"].reverse()
    for i, row in enumerate(s.get("new.drivers")["nics"]):
        row["device"] = f"vmnic{i+6}"
    s.get("new.drivers")["hbas"][0]["device"] = "vmhba9"
    assert results(s)["H-07"].grade == "pass"
    assert results(s)["H-08"].grade == "pass"


def test_existing_identical_storage_switch_can_be_reused():
    s = load_scene("standard")
    current_switch = deepcopy(s.get("host.host-11.network")["switches"][1])
    s.get("new.network")["switches"].append(current_switch)
    for row in s.get("new.network")["pnics"][2:]:
        row["switch"] = current_switch["name"]
    assert results(s)["H-07"].grade == "pass"


def test_vendor_alias_does_not_create_false_intel_conflict():
    s = load_scene("standard")
    s.get("new.identity")["cpu_vendor"] = "GenuineIntel"
    assert results(s)["H-05"].grade == "pass"


def test_core_license_and_unknown_unit_do_not_assume_capacity():
    s = load_scene("standard")
    row = s.get("cluster.vsan_license")
    row.update(unit="core", remaining=55)
    assert results(s)["C-13"].grade == "block"
    row["remaining"] = 56
    assert results(s)["C-13"].grade == "pass"
    row["unit"] = "unknown"
    assert results(s)["C-13"].unavailable
    assert results(s)["C-13"].grade == "confirm"


def test_already_assigned_esxi_license_is_not_counted_twice():
    s = load_scene("standard")
    s.get("vc.licenses")[0].update(remaining=0)
    s.get("new.ownership")["esxi_license_id"] = s.get("vc.licenses")[0]["id"]
    s.get("new.ownership")["owner"] = "this"
    assert results(s)["H-14"].grade == "pass"


def test_missing_license_version_is_unavailable_not_pass():
    s = load_scene("standard")
    s.get("vc.licenses")[0]["version"] = None
    assert results(s)["H-14"].unavailable


def test_vds_newer_than_esxi_blocks():
    s = load_scene("vds")
    for hid in s.get("cluster.host_ids"):
        for sw in s.get(f"host.{hid}.network")["switches"]:
            if sw["type"] == "vds":
                sw["version"] = "8.0.4"
    assert results(s)["H-13"].grade == "block"


def test_findings_fingerprint_ignores_read_timestamp_but_not_changed_evidence():
    s = load_scene("confirmations")
    old = results(s)["H-07"].fingerprint
    s.reads["new.drivers"].read_at = "2099-01-01T00:00:00Z"
    assert results(s)["H-07"].fingerprint == old
    s.get("new.drivers")["nics"][2]["firmware"] = "new-firmware"
    assert results(s)["H-07"].fingerprint != old


def test_R04_zero_total_keeps_raw_values_but_never_negative_remaining():
    s = load_scene("standard")
    row = s.get("cluster.vsan_license")
    row.update(total=0, used=6, remaining=-6, capacity_known=False)
    f = results(s)["C-13"]
    assert f.grade == "confirm" and f.label == "需确认"
    assert "总量 0" in f.current and "已用 6" in f.current and "剩余 未能读取" in f.current
    assert "剩余 -6" not in f.current


def test_R05_default_prefers_current_nodes_license_over_inventory_order():
    s = load_scene("vds")
    original = s.get("vc.licenses")[0]
    alternative = {**deepcopy(original), "id": "different-first", "name": "vSphere Different Edition", "edition_key": "different", "existing_host_ids": [], "in_use_by": []}
    s.get("vc.licenses").insert(0, alternative)
    assert select_esxi_license(s, network_template(s))["id"] == original["id"]
    assert example_plan(s)["license_id"] == original["id"]
    assert results(s)["H-14"].grade == "pass"


@pytest.mark.parametrize("features,known,grade,unavailable", [({"vds":False},True,"block",False), ({"vds":True},True,"confirm",False), (None,False,"confirm",True)])
def test_R05_different_edition_requires_feature_evidence(features,known,grade,unavailable):
    s = load_scene("vds")
    original = s.get("vc.licenses")[0]
    original["remaining"] = 0
    alternative = {**deepcopy(original), "id": "alternative", "name": "Other edition", "edition_key": "other", "remaining": 20, "features": features, "feature_info_known": known, "existing_host_ids": [], "in_use_by": []}
    s.get("vc.licenses").append(alternative)
    f = results(s)["H-14"]
    assert f.grade == grade and f.unavailable is unavailable
    p = example_plan(s)
    selected = next(f for f in validate_plan(s,p) if f.code == "P-09")
    assert selected.grade == grade and selected.unavailable is unavailable


def test_R05_unknown_current_assignment_never_proves_same_edition():
    s = load_scene("standard")
    for host_id in s.get("cluster.host_ids"):
        s.reads.pop(f"host.{host_id}.esxi_license")
    s.get("vc.licenses")[0]["existing_host_ids"] = []
    f = results(s)["H-14"]
    assert f.grade == "confirm" and f.unavailable


def test_R05_no_sufficient_license_generates_customer_import_step():
    from vstacklens.vsan_expansion.planning import manual_steps
    s = load_scene("vds")
    s.get("vc.licenses")[0]["remaining"] = 0
    p = example_plan(s)
    assert results(s)["H-14"].grade == "block"
    assert p["license_id"] == ""
    task = next(row for row in manual_steps(s,p,list(results(s).values())) if row["id"] == "import_license")
    assert task["stage"] == "before"
