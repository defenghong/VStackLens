from datetime import timedelta

from test_deep_historical_attention import raw_event
from test_deep_knowledge_rules import CLUSTER, END, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.reports.deep_view import build_deep_view


ROOT = DeepEntity(type="HostSystem", stable_id="host-root", display_ref="192.0.2.20")
PEER = DeepEntity(type="HostSystem", stable_id="host-peer", display_ref="192.0.2.21")
VM = DeepEntity(type="VirtualMachine", stable_id="vm-test", display_ref="示例虚拟机")
RESTART = "esx.audit.host.poweroff.reason.unavailable"
HA_RESTART = "com.vmware.vc.ha.VmRestartedByHAEvent"
HA_PEER = "com.vmware.vc.HA.NotAllHostAddrsPingable"


def snapshots(dataset, *hosts):
    return [record(dataset, host, "inventory", {"connection_state": "connected"}, selector={"inventory_kind": "knowledge_host"}) for host in hosts]


def test_host_incident_uses_latest_disconnect_and_explicit_peer_and_keeps_outside_events():
    dataset = fixture_dataset()
    dataset.records = snapshots(dataset, ROOT, PEER)
    anchor = END - timedelta(hours=2)
    lost = anchor - timedelta(hours=2)
    dataset.raw_events = [
        raw_event(anchor, 1, RESTART, "", ROOT, CLUSTER),
        raw_event(lost, 2, "vim.event.HostConnectionLostEvent", "", ROOT, CLUSTER),
        raw_event(lost - timedelta(minutes=3), 3, HA_PEER, "vSphere HA cannot reach 192.0.2.20", PEER, CLUSTER),
        raw_event(lost + timedelta(minutes=8), 4, HA_RESTART, "", PEER, CLUSTER, VM),
        raw_event(lost - timedelta(minutes=6), 5, HA_PEER, "vSphere HA cannot reach 192.0.2.20", PEER, CLUSTER),
        raw_event(lost + timedelta(minutes=1), 6, HA_PEER, "vSphere HA cannot reach 192.0.2.200", PEER, CLUSTER),
        raw_event(lost + timedelta(seconds=1), 7, "esx.problem.net.vmnic.linkstate.down", "vmnic0 link down", ROOT),
    ]

    result = DeepAnalyzer().analyze(dataset)

    history = result.report.historical_attention
    [root] = [item for item in result.report.findings if item.rule_id == "knowledge.host-008"]
    effects = {item.title: item for item in root.related_occurrences}
    assert root.still_present is True and root.display_priority == "P3"
    assert set(effects) >= {"主机失联", "HA 主机地址不可达", "物理网卡链路断开", "HA 重新开机"}
    assert effects["HA 主机地址不可达"].count == 1 and effects["HA 重新开机"].object_names == [VM.display_ref]
    [legacy] = [item for item in result.report.findings if item.rule_id == "CL-DEEP-002"]
    assert legacy.occurrences[0].count == 2
    assert not any(item.rule_id == "knowledge.cl-002" for item in history)
    evidence = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.host_incidents")
    assert evidence["incidents"][0]["start"] == (lost - timedelta(minutes=5)).isoformat()
    assert any(group["rule_id"] == "KB-CL-002" for group in evidence["original_groups"])
    assert any("HA 重新开机 1 台虚拟机" in row[1] for card in build_deep_view(result, dataset)["findings"] for row in card["incident_rows"])


def test_cluster_restart_is_not_attributed_to_two_overlapping_host_faults():
    dataset = fixture_dataset()
    dataset.records = snapshots(dataset, ROOT, PEER)
    anchor = END - timedelta(hours=2)
    dataset.raw_events = [
        raw_event(anchor, 1, RESTART, "", ROOT, CLUSTER),
        raw_event(anchor - timedelta(minutes=10), 2, RESTART, "", PEER, CLUSTER),
        raw_event(anchor - timedelta(minutes=15), 3, HA_RESTART, "", CLUSTER, VM),
    ]

    result = DeepAnalyzer().analyze(dataset)

    assert any(item.rule_id == "knowledge.cl-002" for item in result.report.historical_attention)
    root = next(item for item in result.report.findings if item.rule_id == "knowledge.host-008")
    assert not root.related_occurrences
