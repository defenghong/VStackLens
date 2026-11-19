from types import SimpleNamespace as NS

import pytest

from test_deep_knowledge_rules import END, HOST, fixture_dataset
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.uplink_redundancy import _route_device, collect_storage_bindings, collect_vmkernel_bindings


def _network(routes):
    return NS(netStackInstance=[NS(key="defaultTcpipStack", routeTableConfig=NS(ipRoute=routes))])


def _route(network, prefix, device):
    return NS(network=network, prefixLength=prefix, deviceName=device)


@pytest.mark.parametrize("endpoint,duplicate,expected", [("192.0.2.10", False, "vmk1"), ("192.0.2.10", True, None),
                                                       ("nfs.example", False, None)])
def test_only_a_unique_longest_prefix_route_identifies_nfs_interface(endpoint, duplicate, expected):
    routes = [_route("0.0.0.0", 0, "vmk0"), _route("192.0.2.0", 24, "vmk1")]
    if duplicate:
        routes.append(_route("192.0.2.0", 24, "vmk2"))
    assert _route_device(_network(routes), endpoint) == expected


def test_nondefault_stack_and_invalid_route_are_not_storage_binding_evidence():
    network = NS(netStackInstance=[NS(key="vmotion", routeTableConfig=NS(ipRoute=[_route("192.0.2.0", 24, "vmk1")]))])
    assert _route_device(network, "192.0.2.10") is None
    assert _route_device(_network([_route("192.0.2.0", None, "vmk1")]), "192.0.2.10") is None


def test_ipv6_default_stack_route_and_ip_endpoint_with_port():
    network = NS(routeTableInfo=NS(ipv6Route=[_route("2001:db8::", 64, "vmk3")]))
    assert _route_device(network, "[2001:db8::10]:2049") == "vmk3"
    assert _route_device(_network([_route("192.0.2.0", 24, "vmk1")]), "192.0.2.10:2049") == "vmk1"


@pytest.mark.parametrize("role", ["vsanWitness", "vsanExternal"])
def test_vsan_service_variants_are_storage_traffic(role):
    config = NS(virtualNicManagerInfo=NS(netConfig=[
        NS(nicType="vsan", selectedVnic=[]), NS(nicType=role, selectedVnic=["vmk2"]),
    ]))
    assert collect_vmkernel_bindings(NS(), config)["vsan"] == ["vmk2"]


def test_nfs_route_is_used_by_real_collector_projection_and_missing_routes_are_explained():
    network = _network([_route("192.0.2.0", 24, "vmk1")])
    network.vswitch = [NS(name="vSwitch0", pnic=["vmnic0"])]
    network.proxySwitch = []
    network.portgroup = [NS(spec=NS(name="存储端口组", vswitchName="vSwitch0"))]
    network.vnic = [NS(device="vmk1", portgroup="存储端口组")]
    config = NS(network=network, fileSystemVolume=NS(mountInfo=[
        NS(volume=NS(type="NFS", remoteHost="192.0.2.10"), mountInfo=NS(mounted=True)),
    ]))
    host = NS(name=HOST.display_ref, config=config)
    collector = PyVmomiDeepCollector("fixture.invalid", "u", "p")
    dataset = fixture_dataset()
    dataset.records = collector._network_hidden_risk_records([host], dataset.dataset_id, END.isoformat())
    finding = next(row for row in DeepAnalyzer().analyze(dataset).report.findings if row.rule_id == "NET-DEEP-003")
    assert finding.display_priority == "P2" and "NFS 流量" in finding.occurrences[0].detail
    source = next(row for row in dataset.records if row.metadata.get("rule_id") == "NET-DEEP-003")
    assert source.value["storage_binding_sources"][0]["vmkernel_devices"] == ["vmk1"]
    network.netStackInstance[0].routeTableConfig.ipRoute.append(_route("192.0.2.0", 24, "vmk2"))
    dataset.records = collector._network_hidden_risk_records([host], dataset.dataset_id, END.isoformat())
    finding = next(row for row in DeepAnalyzer().analyze(dataset).report.findings if row.rule_id == "NET-DEEP-003")
    assert finding.display_priority == "P3" and "未能核实" in finding.occurrences[0].detail


def test_resource_guard_stops_new_route_and_storage_reads():
    diagnostics = []
    assert collect_storage_bindings(NS(), NS(), resource_guard=lambda: "budget_exceeded", diagnostics=diagnostics) == {}
    assert diagnostics[0]["status"] == "not_requested"
