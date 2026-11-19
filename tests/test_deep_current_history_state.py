from datetime import timedelta
from types import SimpleNamespace as NS

from test_deep_historical_attention import raw_event
from test_deep_knowledge_rules import CLUSTER, END, HOST, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.kb_inventory import read_host_facts


def host_snapshot(dataset, connection, availability=None):
    facts = read_host_facts(NS(runtime=NS(connectionState=connection, dasHostState=NS(state=availability))))
    return record(dataset, HOST, "inventory", facts, selector={"inventory_kind": "knowledge_host"})


def test_historical_ha_uses_live_availability_and_only_relevant_config_issues():
    dataset = fixture_dataset()
    dataset.raw_events = [raw_event(END - timedelta(hours=1), 1, "vim.event.HostDasErrorEvent", "", HOST, CLUSTER)]
    host = host_snapshot(dataset, "connected", "connectedToMaster")
    cluster = record(dataset, CLUSTER, "inventory", {"ha_enabled": True, "ha_issues_complete": True, "ha_issues": [
        {"event_types": ["hostdaserror"], "host_id": "unrelated"},
    ]}, selector={"inventory_kind": "knowledge_cluster"})
    network = record(dataset, HOST, "config", {"host_signatures": [
        {"host_id": HOST.stable_id, "cluster_id": CLUSTER.stable_id},
    ]}, rule="NET-DEEP-004")
    dataset.records = [host, cluster, network]

    analysis = DeepAnalyzer().analyze(dataset)
    [finding] = [row for row in analysis.report.historical_attention if row.rule_id == "CL-DEEP-002"]
    assert finding.occurrences[0].recovery_note == "采集时主机 HA 状态正常"

    cluster.value["ha_issues"][0]["host_id"] = HOST.stable_id
    analysis = DeepAnalyzer().analyze(dataset)
    assert any(row.rule_id == "CL-DEEP-002" and row.display_priority == "P1" for row in analysis.report.findings)

    cluster.value["ha_issues"] = []
    host.value["das_host_state"] = "fdmUnreachable"
    analysis = DeepAnalyzer().analyze(dataset)
    assert any(row.rule_id == "CL-DEEP-002" and row.still_present for row in analysis.report.findings)


def test_host_connection_loss_uses_capture_state_before_seven_day_fallback():
    dataset = fixture_dataset()
    dataset.raw_events = [raw_event(END - timedelta(hours=1), 1, "vim.event.HostCnxFailedNetworkErrorEvent", "", HOST)]
    dataset.records = [host_snapshot(dataset, "connected")]
    result = DeepAnalyzer().analyze(dataset)
    [finding] = [row for row in result.report.historical_attention if row.rule_id == "NET-DEEP-002"]
    assert finding.occurrences[0].recovery_note == "采集时主机已连接"

    dataset.records[0].value["connection_state"] = "notResponding"
    result = DeepAnalyzer().analyze(dataset)
    assert any(row.rule_id == "NET-DEEP-002" and row.still_present for row in result.report.findings)
