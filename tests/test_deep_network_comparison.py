from test_deep_knowledge_rules import CLUSTER, HOST, fixture_dataset, record
from types import SimpleNamespace as NS
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity, DeepResultStatus
from vstacklens.reports.deep_view import build_deep_view
from vstacklens.deep.uplink_redundancy import collect_vmkernel_bindings


def test_network_comparison_keeps_cluster_name_and_values_for_each_host():
    dataset = fixture_dataset()
    host_b = DeepEntity(type="HostSystem", stable_id="host-b", display_ref="示例主机乙")
    observations = [{"host_id": HOST.stable_id, "value": 1500}, {"host_id": host_b.stable_id, "value": 9000}]
    source = record(dataset, HOST, "config", {"differences": [{
        "cluster_id": CLUSTER.stable_id, "network_type": "vmkernel_nics", "network_key": "管理网络",
        "property": "mtu", "observations": observations,
    }]}, rule="NET-DEEP-004")
    source.finding = True
    dataset.records = [source, record(dataset, CLUSTER, "inventory", {}), record(dataset, host_b, "inventory", {})]

    result = DeepAnalyzer().analyze(dataset)
    [finding] = build_deep_view(result, dataset)["findings"]
    assert finding["objects"][0]["name"] == f"{CLUSTER.display_ref} / 管理网络（VMkernel）"
    assert finding["symptom"].find("管理网络") >= 0
    assert [row[1] for row in finding["object_records"]] == [f"{HOST.display_ref}：MTU 1500", f"{host_b.display_ref}：MTU 9000"]

    observations[1]["value"] = None
    result = DeepAnalyzer().analyze(dataset)
    assert not result.report.findings and result.report.unconfirmed_network_differences == 1
    assert next(rule for rule in result.rule_results if rule.rule_id == "NET-DEEP-004").status == DeepResultStatus.INSUFFICIENT_DATA


def test_explicit_vsan_binding_raises_mtu_drift_without_raising_other_networks():
    dataset, source, host_b = _scope_fixture(bindings=False)
    source.value["host_signatures"][0]["vsan_network_keys"] = ["vmk1"]
    values = [{"host_id": HOST.stable_id, "value": 1500}, {"host_id": host_b.stable_id, "value": 9000}]
    source.value["differences"] = [
        {"cluster_id": CLUSTER.stable_id, "network_type": "vmkernel_nics", "network_key": key,
         "property": "mtu", "observations": values}
        for key in ("vmk1", "vmk2")
    ]
    source.finding = True
    cards = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)["findings"]
    assert {card["objects"][0]["object"]: card["level"] for card in cards} == {
        "vmk1（VMkernel）": "P2", "vmk2（VMkernel）": "P3",
    }


def _scope_fixture(*, enabled=True, bindings=True, differences=()):
    dataset = fixture_dataset()
    host_b = DeepEntity(type="HostSystem", stable_id="host-b", display_ref="示例主机乙")
    source = record(dataset, HOST, "config", {"differences": list(differences), "host_signatures": []}, rule="NET-DEEP-004")
    source.finding = bool(differences)
    dataset.records = [source, record(dataset, CLUSTER, "inventory", {}), record(dataset, host_b, "inventory", {})]
    for host, selected in ((HOST, True), (host_b, False)):
        signature = {"portgroups": {"vSwitch0/端口组": {}} if selected else {}, "vmkernel_nics": {}}
        row = {"host_id": host.stable_id, "cluster_id": CLUSTER.stable_id, "signature": signature}
        if bindings:
            row["vmkernel_bindings"] = {"management": ["vmk0"], "vmotion": ["vmk1"] if selected else [], "vsan": ["vmk2"] if selected else []}
            row["vmkernel_portgroups"] = []
        source.value["host_signatures"].append(row)
    if bindings:
        source.value["cluster_scope"] = {CLUSTER.stable_id: {"host_count": 2, "vsan_enabled": enabled}}
    return dataset, source, host_b


def test_vm_portgroup_and_service_membership_have_distinct_titles_and_grades():
    membership = {
        "cluster_id": CLUSTER.stable_id, "network_type": "portgroups", "network_key": "vSwitch0/端口组",
        "property": "membership", "host_ids": [HOST.stable_id], "cluster_host_count": 2,
    }
    dataset, _, host_b = _scope_fixture(differences=[membership])
    result = DeepAnalyzer().analyze(dataset)
    cards = {card["title"]: card for card in build_deep_view(result, dataset)["findings"]}
    assert {title: card["level"] for title, card in cards.items()} == {
        "集群内主机缺少虚拟机端口组": "P3", "集群内主机 vMotion 网络不一致": "P3", "集群内主机 vSAN 网络不一致": "P2",
    }
    assert [row[1] for row in cards["集群内主机缺少虚拟机端口组"]["object_records"]] == [
        f"已配置：{HOST.display_ref}", f"缺少配置：{host_b.display_ref}",
    ]


def test_service_comparison_works_with_matching_names_and_with_missing_bindings():
    dataset, source, _ = _scope_fixture(enabled=False)
    result = DeepAnalyzer().analyze(dataset)
    [finding] = result.report.findings
    assert finding.title == "集群内主机 vMotion 网络不一致"
    source.value["host_signatures"][1]["vmkernel_bindings"].pop("vmotion")
    result = DeepAnalyzer().analyze(dataset)
    assert not result.report.findings
    assert next(rule for rule in result.rule_results if rule.rule_id == "NET-DEEP-004").status == DeepResultStatus.INSUFFICIENT_DATA


def test_legacy_vmkernel_name_difference_in_a_non_vsan_cluster_is_not_a_finding():
    membership = {"cluster_id": CLUSTER.stable_id, "network_type": "vmkernel_nics", "network_key": "VMkernel", "property": "membership",
                  "host_ids": [HOST.stable_id], "cluster_host_count": 2}
    dataset, source, host_b = _scope_fixture(bindings=False, differences=[membership])
    source.value["host_signatures"][0]["signature"]["vmkernel_nics"] = {"VMkernel": {"mtu_values": [1500]}}
    dataset.records.extend([
        record(dataset, CLUSTER, "vsan_health", {"status": "not_applicable"}),
        record(dataset, HOST, "inventory", {"vsan_vmk_missing": False}, selector={"inventory_kind": "knowledge_host"}),
        record(dataset, host_b, "inventory", {"vsan_vmk_missing": True}, selector={"inventory_kind": "knowledge_host"}),
    ])
    result = DeepAnalyzer().analyze(dataset)
    assert not result.report.findings
    diagnosis = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.network_comparison")
    assert any(row["reason"] == "集群未启用 vSAN，不计入" for row in diagnosis["excluded"])
    assert any(row["service"] == "vMotion" for row in diagnosis["unconfirmed"])


def test_vmkernel_capture_distinguishes_empty_selection_from_an_unread_role():
    config = NS(virtualNicManagerInfo=NS(netConfig=[NS(nicType="management", selectedVnic=["management.key-vim.host.VirtualNic-vmk0"])]))
    fallback = NS(info=NS(netConfig=[NS(nicType="vmotion", selectedVnic=[]), NS(nicType="vsan", selectedVnic=["unknown"])]))
    host = NS(configManager=NS(virtualNicManager=fallback))
    assert collect_vmkernel_bindings(host, config) == {"management": ["vmk0"], "vmotion": [], "vsan": None}


def test_vmkernel_names_can_differ_when_the_hosts_have_the_same_services():
    membership = {
        "cluster_id": CLUSTER.stable_id, "network_type": "portgroups", "network_key": "vSwitch0/端口组",
        "property": "membership", "host_ids": [HOST.stable_id], "cluster_host_count": 2,
    }
    dataset, source, _ = _scope_fixture(enabled=False, differences=[membership])
    first, second = source.value["host_signatures"]
    first["vmkernel_portgroups"] = ["vSwitch0/端口组"]
    second["vmkernel_portgroups"] = ["vSwitch0/另一个端口组"]
    second["signature"]["portgroups"] = {"vSwitch0/另一个端口组": {}}
    second["vmkernel_bindings"]["vmotion"] = ["vmk3"]
    assert not DeepAnalyzer().analyze(dataset).report.findings
