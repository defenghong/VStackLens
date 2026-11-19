from types import SimpleNamespace as NS

from test_deep_knowledge_rules import END, HOST, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.reports.deep_view import build_deep_view


def test_uplink_deficit_counts_switches_and_reports_unknowns_separately():
    collector = PyVmomiDeepCollector("fixture.invalid", "readonly", "dummy")
    switch = NS(name="vSwitch0", pnic=["key-vim.host.PhysicalNic-vmnic0"])
    vsan = NS(dvsName="存储交换机", dvsUuid="uuid-vsan", pnic=["vmnic4"])
    unknown = NS(name="vSwitch2", pnic=None)
    network = NS(
        vswitch=[switch, unknown], proxySwitch=[vsan],
        portgroup=[NS(spec=NS(name="管理端口组", vswitchName="vSwitch0"))],
        vnic=[NS(device="vmk0", portgroup="管理端口组"),
              NS(device="vmk1", spec=NS(distributedVirtualPort=NS(switchUuid="uuid-vsan")))],
    )
    bindings = NS(netConfig=[NS(nicType="management", selectedVnic=["management.key-vim.host.VirtualNic-vmk0"]),
                            NS(nicType="vsan", selectedVnic=["vmk1"])])
    host = NS(name=HOST.display_ref, _moId="host-fixture", config=NS(network=network), configManager=NS(virtualNicManager=NS(info=bindings)))
    dataset = fixture_dataset()
    dataset.records = collector._network_hidden_risk_records([host], dataset.dataset_id, END.isoformat())

    result = DeepAnalyzer().analyze(dataset)
    view = build_deep_view(result, dataset)

    findings = {row["level"]: row for row in view["findings"] if row["title"] == "主机上联冗余不足"}
    assert all("1 个主机与交换机组合" in row["symptom"] for row in findings.values())
    assert findings["P3"]["object_records"] == [[f"{HOST.display_ref} / vSwitch0", "只有 1 条上联（vmnic0），承载管理网络"]]
    assert findings["P2"]["object_records"] == [[f"{HOST.display_ref} / 存储交换机", "只有 1 条上联（vmnic4），承载 vSAN 流量"]]
    assert view["summary"]["uplink_gaps"] == [[f"{HOST.display_ref} / vSwitch2", "上联数量资料不足"]]


def test_old_saved_dvs_uuid_uses_the_stored_switch_display_name():
    dataset = fixture_dataset()
    current = record(dataset, HOST, "config", {"single_or_zero_uplink_switches": [
        {"key": "switch-uuid", "type": "vDS proxy", "uplink_count": 1, "uplinks": ["vmnic5"]},
    ]}, rule="NET-DEEP-003")
    current.finding = True
    names = record(dataset, HOST, "config", {"distributed_network_profiles": {
        "switches": [{"uuid": "switch-uuid", "name": "已保存名称"}],
    }}, rule="NET-DEEP-004")
    dataset.records = [current, names]
    view = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)
    assert view["findings"][0]["objects"][0]["name"].endswith(" / 已保存名称")


def test_zero_uplink_requires_a_vmkernel_interface_and_old_topology_still_works():
    dataset = fixture_dataset()
    current = record(dataset, HOST, "config", {"single_or_zero_uplink_switches": [
        {"key": "空闲交换机", "type": "vSwitch", "uplink_count": 0, "services": []},
        {"key": "在用交换机", "type": "vSwitch", "uplink_count": 0, "vmkernel_in_use": True},
        {"key": "待核交换机", "type": "vSwitch", "uplink_count": 0},
    ]}, rule="NET-DEEP-003")
    current.finding = True
    topology = record(dataset, HOST, "config", {"host_signatures": [{
        "host_id": HOST.stable_id, "signature": {
            "vswitches": {"空闲交换机": {}, "在用交换机": {}},
            "portgroups": {"空闲交换机/仅虚拟机": {}, "在用交换机/管理": {}},
            "vmkernel_nics": {"管理": {"mtu_values": [1500]}},
        },
    }]}, rule="NET-DEEP-004")
    inventory = record(dataset, HOST, "inventory", {"vmkernel": {"vmk0": []}}, selector={"inventory_kind": "knowledge_host"})
    dataset.records = [current, topology, inventory]
    result = DeepAnalyzer().analyze(dataset)
    [finding] = [item for item in build_deep_view(result, dataset)["findings"] if item["title"] == "主机上联冗余不足"]
    assert "1 个主机与交换机组合" in finding["symptom"]
    assert [item["name"] for item in finding["objects"]] == [f"{HOST.display_ref} / 在用交换机"]
    usage = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.uplink_usage")["hosts"][0]
    assert usage["unwired"][0]["reason"] == "未接线、未承载服务，不计入"
    assert usage["unknown"][0]["key"] == "待核交换机"
