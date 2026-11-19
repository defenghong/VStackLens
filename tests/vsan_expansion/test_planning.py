from copy import deepcopy

import pytest

from vstacklens.vsan_expansion.checks import cluster_checks, host_checks
from vstacklens.vsan_expansion.fixtures import example_plan, load_scene
from vstacklens.vsan_expansion.planning import build_plan, future_steps, manual_steps, network_template, validate_plan, planned_vmks, service_roles, verify_network, verify_planned_network
from vstacklens.vsan_expansion.planning.planner import capacity_change, effective_switches, structural_network, suggested_ip


def setup(name="standard"):
    s = load_scene(name)
    return s, example_plan(s)


def nested_sample(name="sample-original.json"):
    import json
    from pathlib import Path
    from vstacklens.vsan_expansion.model import Snapshot
    return Snapshot.from_dict(json.loads((Path(__file__).parent / "fixtures_batch3" / name).read_text(encoding="utf-8-sig")))


def test_n04_real_nested_sample_three_nodes_match_despite_port_keys_and_unused_pg():
    s = nested_sample()
    t = network_template(s)
    assert t["consensus_count"] == 3 and not t["differences"]
    assert t["host_name"] == "10.20.10.10"
    p = build_plan(s)
    result = next(f for f in validate_plan(s, p) if f.code == "P-04")
    assert result.grade == "pass" and "参考节点 10.20.10.10，3 台一致" in result.current
    assert "host-9" not in result.current
    assert [u["selected_nic"] for u in p["network"]["uplinks"]] == ["vmnic1", "vmnic2", "vmnic3"]


def test_n04_relevant_vlan_change_still_breaks_consensus():
    s = nested_sample()
    s.get("host.host-13.network")["vmks"][1]["vlan"] = 999
    assert network_template(s)["consensus_count"] == 2
    assert network_template(s)["differences"]


def test_nested_default_stack_gateway_is_accepted_only_if_inherited_and_verified():
    s = nested_sample()
    p = build_plan(s)
    p["network"]["vmks"]["vsan"]["ip"] = "10.20.20.40"
    p["network"]["vmks"]["vmotion"]["ip"] = "10.20.30.40"
    assert not [f for f in validate_plan(s, p) if f.code.startswith("P-02") and f.grade == "block"]
    p["network"]["vmks"]["vsan"]["gateway"] = "10.20.10.254"
    assert check(s, p, "P-02/vsan").grade == "block"


def test_nested_archive_blocks_only_actual_stats_health_after_ips_are_filled():
    s = nested_sample()
    p = build_plan(s)
    p["base"]["hostname"] = "nested-esxi04"  # The source archive has duplicate localhost names.
    p["network"]["vmks"]["vsan"]["ip"] = "10.20.20.40"
    p["network"]["vmks"]["vmotion"]["ip"] = "10.20.30.40"
    fs = cluster_checks(s) + host_checks(s, network_template(s)) + validate_plan(s, p)
    assert {f.code for f in fs if f.grade == "block"} == {"C-04"}


def test_batch3_derived_archive_has_only_the_documented_stats_leaf_change():
    import json
    import hashlib
    from pathlib import Path
    folder = Path(__file__).parent / "fixtures_batch3"
    raw = json.loads((folder / "sample-original.json").read_text(encoding="utf-8-sig"))
    green = json.loads((folder / "sample-stats-green.json").read_text(encoding="utf-8-sig"))
    differences = []
    def walk(a, b, path=""):
        if isinstance(a, dict) and isinstance(b, dict):
            assert a.keys() == b.keys()
            for key in a:
                walk(a[key], b[key], path + "/" + key)
        elif isinstance(a, list) and isinstance(b, list):
            assert len(a) == len(b)
            for i, (old, new) in enumerate(zip(a, b)):
                walk(old, new, path + "/" + str(i))
        elif a != b:
            differences.append((path, a, b))
    walk(raw, green)
    assert differences == [("/reads/cluster.health/value/tests/9/status", "red", "green")]
    evidence = json.loads((folder / "simulation-evidence.json").read_text(encoding="utf-8"))
    assert evidence["archive_sha256"] == hashlib.sha256((folder / "sample-stats-green.json").read_bytes()).hexdigest()
    assert evidence["simulation_only"] and evidence["source"] == "用户提供事实，非存档SDK读取"


def check(s, p, code):
    return next(f for f in validate_plan(s, p) if f.code == code)


def test_live_planning_suggests_but_does_not_fill_ips():
    s = load_scene("standard")
    p = build_plan(s)
    assert p["network"]["vmks"]["vsan"]["ip"] == ""
    assert p["network"]["vmks"]["vmotion"]["ip"] == ""
    assert p["network"]["vmks"]["vsan"]["suggested_ip"] == "198.18.30.14"
    assert p["base"]["hostname"] == "esxi04"
    assert p["base"]["hostname"] != s.get("host.host-11.base")["hostname"]


def test_template_consensus_ignores_host_device_ids_and_vmk_ip():
    s, _ = setup()
    node = s.get("host.host-12.network")
    node["switches"].reverse()
    for sw in node["switches"]:
        sw["id"] = "host-local-different-id"
        for index, u in enumerate(sw["uplinks"]):
            u["nic"] = f"vmnic{index+20}"
    node["vmks"].reverse()
    for index, v in enumerate(node["vmks"]):
        v["device"] = f"vmk{index+20}"
        v["mac"] = "unique-mac"
    assert network_template(s)["consensus_count"] == 3
    assert not network_template(s)["differences"]


def test_template_majority_and_selected_reference_are_preserved():
    s, _ = setup()
    s.get("host.host-12.network")["vmks"][2]["vlan"] = 99
    t = network_template(s)
    assert t["consensus_count"] == 2
    assert t["differences"]
    assert t["host_id"] in {"host-11", "host-13"}
    assert network_template(s, "host-12")["host_id"] == "host-12"


def test_template_distinguishes_unexpected_subnet():
    s, p = setup()
    s.get("host.host-12.network")["vmks"][2]["ip"] = "198.18.31.12"
    assert check(s, p, "P-04").grade == "confirm"


@pytest.mark.parametrize("edit,code", [
    (lambda s,p: p["network"]["uplinks"].pop(), "P-01"),
    (lambda s,p: p["network"]["uplinks"][1].update(selected_nic=p["network"]["uplinks"][0]["selected_nic"]), "P-01"),
    (lambda s,p: p["network"]["uplinks"][1].update(slot="invalid/uplink"), "P-01"),
    (lambda s,p: p["network"]["uplinks"][0].update(selected_nic="vmnic0"), "P-01"),
    (lambda s,p: s.get("new.network")["pnics"][2].update(link_up=False), "P-01"),
    (lambda s,p: s.get("new.network")["pnics"][2].update(switch="busy-switch"), "P-01"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(ip="invalid"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(ip="198.18.31.14"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(ip="198.18.30.13"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(ip="198.18.30.255"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(mask="invalid"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(gateway="192.0.2.1"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(mtu=10000), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(mtu="not-number"), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(vlan=4096), "P-02/vsan"),
    (lambda s,p: p["network"]["vmks"]["vsan"].update(switch="missing"), "P-02/vsan"),
    (lambda s,p: p["probe_results"].update(vsan={"ip":"198.18.30.14", "reply":True}), "P-02/vsan"),
    (lambda s,p: p["disk_groups"][0].update(cache=p["disk_groups"][0]["capacity"][0]), "P-05"),
    (lambda s,p: p["disk_groups"][0].update(capacity=[]), "P-05"),
    (lambda s,p: p["disk_groups"][0].update(capacity=p["disk_groups"][0]["capacity"]*2), "P-05"),
    (lambda s,p: s.get("new.disks")[0].update(ssd=False), "P-05"),
    (lambda s,p: s.get("new.disks")[0].update(partitions=True), "P-05"),
    (lambda s,p: s.get("new.disks")[0].update(boot=None), "P-05"),
    (lambda s,p: s.get("new.disks")[1].update(ssd=False), "P-05"),
    (lambda s,p: s.get("cluster.settings").update(fault_domains=[{"name":"Rack-A"}]), "P-07"),
    (lambda s,p: p.update(license_id=""), "P-09"),
    (lambda s,p: s.get("vc.licenses")[0].update(remaining=0), "P-09"),
    (lambda s,p: s.get("vc.licenses")[0].update(version="7.0"), "P-09"),
])
def test_invalid_plans_block(edit, code):
    s, p = setup()
    edit(s, p)
    assert check(s, p, code).grade == "block"


def test_unknown_or_no_reply_probe_does_not_claim_address_is_free():
    s, p = setup()
    p["probe_results"]["vsan"] = {"ip":"198.18.30.14", "reply":None, "error":"timeout"}
    assert check(s, p, "P-02/vsan").grade == "pass"
    p["probe_results"]["vsan"]["reply"] = False
    assert check(s, p, "P-02/vsan").grade == "pass"
    assert "不代表" in check(s, p, "P-02/vsan").current


def test_edited_vmks_override_effective_portgroup_and_future_plan():
    s, p = setup()
    p["network"]["vmks"]["vsan"].update(vlan=31, mtu=1500)
    result = effective_switches(p)
    pg = next(pg for sw in result for pg in sw["portgroups"] if pg["name"] == "vSAN")
    assert pg["vlan"] == 31
    fs = validate_plan(s, p)
    assert {"P-03/vsan/vlan", "P-03/vsan/mtu"} <= {f.code for f in fs if f.grade == "confirm"}
    step = next(r for r in future_steps(s, p, []) if r["number"] == 7)
    assert any(pg["vlan"] == 31 for sw in step["after"]["switches"] for pg in sw["portgroups"] if pg["name"] == "vSAN")


def test_disks_capacity_excludes_cache_and_duplicate_entries():
    s, p = setup()
    change = capacity_change(s, p)
    assert change["added"] == 4*1920*1024**3
    assert change["after"] == change["before"] + change["added"]
    p["disk_groups"][0]["capacity"].append(p["disk_groups"][0]["capacity"][0])
    assert capacity_change(s, p)["added"] == change["added"]


def test_cache_smaller_and_fewer_capacity_disks_need_confirmation():
    s, p = setup()
    s.get("new.disks")[0]["size_bytes"] //= 2
    p["disk_groups"][0]["capacity"].pop()
    f = check(s, p, "P-06")
    assert f.grade == "confirm" and "缓存盘" in f.current and "容量盘数" in f.current


def test_existing_identical_network_is_reused_but_conflict_blocks():
    s, p = setup()
    planned = deepcopy(effective_switches(p)[0])
    for u in planned["uplinks"]:
        u["nic"] = next(m["selected_nic"] for m in p["network"]["uplinks"] if m["name"] == u["name"])
    s.get("new.network")["switches"].append(planned)
    for role, row in p["network"]["vmks"].items():
        s.get("new.network")["vmks"].append(deepcopy(row))
    assert check(s, p, "P-08").grade == "confirm"
    planned["mtu"] = 1500
    assert check(s, p, "P-08").grade == "block"


def test_same_named_portgroup_elsewhere_is_checked():
    s, p = setup()
    s.get("new.network")["switches"][0]["portgroups"].append({"name":"vSAN", "vlan":99, "teaming":{}})
    assert check(s, p, "P-08").grade == "block"


def test_manual_cleanup_identifies_disk_and_never_offers_boot_disk():
    s, p = setup()
    d = s.get("new.disks")[0]
    d.update(eligible=False, partitions=True)
    p["cleanup_disk_ids"] = [d["id"]]
    steps = manual_steps(s, p, [])
    cleanup = next(m for m in steps if m["id"].startswith("clean/"))
    assert d["id"] in cleanup["target"] and d["serial"] in cleanup["target"]
    assert "删除盘上数据" in cleanup["how"]
    d["boot"] = True
    assert not any(m["id"].startswith("clean/") for m in manual_steps(s, p, []))


def test_management_migration_is_only_manual_midway_step():
    s, p = setup("management-vds")
    ms = manual_steps(s, p, [])
    row = next(m for m in ms if m["id"] == "management_migration")
    assert row["stage"] == "during"
    steps = future_steps(s, p, ms)
    row = next(r for r in steps if r["number"] == 9)
    assert row["who"] == "人工" and row["write_methods"] == []


def test_future_steps_are_descriptions_have_two_confirmation_points_and_postcheck():
    s, p = setup()
    # Exercise every conditional software step without executing any of them.
    p["base"]["domain"] = "changed.example.test"
    s.get("new.base")["ntpd_running"] = False
    ms = manual_steps(s, p, [])
    steps = future_steps(s, p, ms)
    indices = [r["number"] for r in steps]
    assert indices.index(10) < indices.index(11) < indices.index(12) < indices.index(13) < indices.index(14) < indices.index(15)
    assert next(r for r in steps if r["number"] == 2)["after"] == "数据中心下的独立主机"
    assert next(r for r in steps if r["number"] == 11)["after"]["maintenance"] is True
    assert next(r for r in steps if r["number"] == 14)["checkpoint"].startswith("②")
    assert "自动进入" in next(r for r in steps if r["number"] == 10)["action"]
    assert all(all(key in row for key in ("who","object","before","after","verify","checkpoint","failure","write_methods")) for row in steps)
    assert all("不自动回退" in row["failure"] for row in steps)
    s.get("new.ownership").update(owner="this", location="standalone")
    assert not any(row["number"] == 2 for row in future_steps(s, p, ms))


def test_fault_domain_plan_is_reflected_in_future_configuration():
    s, p = setup()
    s.get("cluster.settings")["fault_domains"] = [{"name":"Rack-A"}]
    p["fault_domain"] = "Rack-A"
    assert check(s,p,"P-07").grade == "pass"
    step = next(row for row in future_steps(s,p,[]) if row["number"] == 11)
    assert step["after"]["fault_domain"] == "Rack-A"
    assert "故障域" in step["action"] and step["write_methods"] == []


def test_R08_shared_vmk_has_one_ip_one_creation_with_both_services():
    s,p = setup("shared-vmk")
    assert list(p["network"]["vmks"]) == ["shared"]
    assert service_roles(p["network"]["vmks"]["shared"]) == ["vmotion", "vsan"]
    assert not [f for f in validate_plan(s,p) if f.grade != "pass"]
    future = [row for row in future_steps(s,p,[]) if row["number"] == 8]
    assert len(future) == 1 and "vMotion、vSAN" in future[0]["action"]
    assert len({row["ip"] for _,row in planned_vmks(p)}) == 1


def test_R08_split_plan_cannot_replace_shared_template():
    s,p = setup("shared-vmk")
    row = p["network"]["vmks"].pop("shared")
    p["network"]["vmks"] = {"vmotion":{**deepcopy(row),"roles":["vmotion"]}, "vsan":{**deepcopy(row),"roles":["vsan"]}}
    assert check(s,p,"P-02/structure").grade == "block"


def test_R08_management_extra_vmotion_is_confirmation_not_existing_vmk_conflict():
    s,p = setup("shared-vmk")
    s.get("new.network")["vmks"][0]["roles"].append("vmotion")
    f = check(s,p,"P-08/management/vmk0")
    assert f.grade == "confirm" and "现有节点没有" in f.current
    assert check(s,p,"P-08").grade == "pass"


def test_R09_unrelated_empty_switch_pg_and_vmk_do_not_create_template_warning():
    s,p = setup()
    n = s.get("host.host-12.network")
    n["switches"].append({"name":"unused-empty", "type":"vss", "uplinks":[], "portgroups":[], "mtu":1500})
    n["switches"][1]["portgroups"].append({"name":"Unrelated VM PG", "vlan":999})
    n["vmks"].append({"device":"vmk9", "roles":["provisioning"], "ip":"203.0.113.1", "mask":"255.255.255.0", "switch":"unused-empty", "portgroup":"Provisioning"})
    t = network_template(s)
    assert not t["differences"] and t["consensus_count"] == 3
    assert check(s,p,"P-04").grade == "pass"
    assert any(row["switches"] for row in t["reference_only_differences"])
    assert all(pg["name"] != "Unrelated VM PG" for sw in build_plan(s,"host-12")["network"]["switches"] for pg in sw["portgroups"])


def test_R09_related_management_difference_still_requires_confirmation():
    s,p = setup()
    s.get("host.host-12.network")["vmks"][0]["vlan"] = 11
    assert check(s,p,"P-04").grade == "confirm"


def test_X05_manual_network_verification_is_pure_and_steps_are_zero_write():
    s,p = setup("verify-only")
    before = s.to_dict()
    assert all(f.grade == "pass" for f in verify_network(s,p))
    assert s.to_dict() == before
    steps = [row for row in future_steps(s,p,[]) if row["number"] in (7,8)]
    assert {row["number"] for row in steps} == {7,8}
    assert all("只核对" in row["action"] and row["write_methods"] == [] for row in steps)
    assert any(row["number"] == 10 for row in future_steps(s,p,[]))


@pytest.mark.parametrize("edit", [
    lambda n: n["switches"][1].update(type="vds"),
    lambda n: n["switches"][1].update(name="wrong-name"),
    lambda n: n["switches"][1].update(mtu=1500),
    lambda n: n["switches"][1]["teaming"].update(active=["uplink1"],standby=["uplink2"]),
    lambda n: n["switches"][1]["teaming"].update(unused=None),
    lambda n: n["switches"][1]["uplinks"][0].update(nic="vmnic9"),
    lambda n: n["switches"][1]["uplinks"][0].update(role="standby"),
    lambda n: n["switches"][1]["portgroups"][1].update(vlan=99),
    lambda n: n["switches"][1]["portgroups"][1]["teaming"].update(policy=None),
    lambda n: n["vmks"][2].update(ip="198.18.30.15"),
    lambda n: n["vmks"][2].update(mask="255.255.0.0"),
    lambda n: n["vmks"][2].update(tcpip_stack="wrong-stack"),
    lambda n: n["vmks"][2].update(roles=[]),
])
def test_X05_actual_network_differences_block(edit):
    s,p = setup("verify-only")
    edit(s.get("new.network"))
    assert any(f.grade == "block" for f in verify_network(s,p))


def test_X05_editing_plan_to_match_wrong_vlan_cannot_override_cluster_template():
    s,p = setup("verify-mismatch")
    p["network"]["vmks"]["vsan"]["vlan"] = 31
    assert any(f.grade == "block" and "vlan" in f.current for f in verify_network(s,p))


def test_X05_extra_management_mark_is_confirmed_separately():
    s,p = setup("verify-only")
    s.get("new.network")["vmks"][0]["roles"].append("vmotion")
    findings = verify_network(s,p)
    assert not any(f.grade == "block" for f in findings)
    assert any(f.grade == "confirm" and f.code.startswith("N-05") for f in findings)


def test_R08_vss_binding_translates_template_nics_to_new_host_mapping():
    s,p = setup()
    for old,new in (("vmnic2","vmnic4"),("vmnic3","vmnic5")):
        next(row for row in s.get("new.network")["pnics"] if row["device"] == old)["device"] = new
        next(row for row in p["network"]["uplinks"] if row["selected_nic"] == old)["selected_nic"] = new
    switch = effective_switches(p)[0]
    assert switch["teaming"]["active"] == ["vmnic4","vmnic5"]
    assert all(pg["teaming"]["active"] == ["vmnic4","vmnic5"] for pg in switch["portgroups"])
    switch["uplinks"] = [{"name":u["name"],"nic":u["selected_nic"],"role":u["role"]} for u in p["network"]["uplinks"]]
    s.get("new.network")["switches"].append(switch)
    for _,row in planned_vmks(p):
        s.get("new.network")["vmks"].append(deepcopy(row))
    assert all(f.grade == "pass" for f in verify_network(s,p))


def test_X07_approved_vlan_mtu_changes_match_plan_readback_but_management_stays_original():
    s,p = setup("verify-only")
    p["network"]["mode"] = "configure"
    p["network"]["vmks"]["vsan"].update(vlan=31,mtu=1500)
    new_vsan = next(v for v in s.get("new.network")["vmks"] if "vsan" in v["roles"])
    new_vsan.update(vlan=31,mtu=1500)
    pg = next(pg for sw in s.get("new.network")["switches"] for pg in sw["portgroups"] if pg["name"] == "vSAN")
    pg["vlan"] = 31
    assert all(f.grade == "pass" for f in verify_planned_network(s,p))
    assert any(f.grade == "block" for f in verify_network(s,p))
    new_vsan["vlan"] = 32
    assert any(f.grade == "block" and "31" in f.current and "32" in f.current for f in verify_planned_network(s,p))
    new_vsan["vlan"] = 31
    s.get("new.network")["vmks"][0]["mtu"] = 1400
    assert any(f.grade == "block" and "management" in f.code for f in verify_planned_network(s,p))
