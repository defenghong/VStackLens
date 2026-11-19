from datetime import timedelta

from test_deep_knowledge_rules import END, HOST, fixture_dataset, history_row, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.deep.kb_analysis import evaluate_knowledge
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record
from vstacklens.reports.deep_view import build_deep_view


def switch_snapshot(dataset, ports, state):
    dataset.records = [
        record(dataset, HOST, "config", {"switch_count": 1, "uplink_switches": [
            {"key": "vSwitch0", "uplink_count": len(ports), "uplinks": ports},
        ]}, rule="NET-DEEP-003"),
        record(dataset, HOST, "inventory", {"vmnic_down": state}, selector={"inventory_kind": "knowledge_host"}),
    ]


def link(minutes, nic, down):
    kind = "problem" if down else "clear"
    state = "down" if down else "up"
    return history_row(END - timedelta(minutes=minutes), f"esx.{kind}.net.vmnic.linkstate.{state}", nic)


def link_groups(dataset, events):
    result = evaluate_knowledge(dataset, events)
    return {row["object"]: row for row in result.diagnostics["rules"]["KB-NET-004"]["groups"]}


def test_uses_link_history_before_snapshot_for_other_uplinks():
    dataset = fixture_dataset()
    switch_snapshot(dataset, ["vmnic0", "vmnic1", "vmnic2"], {"vmnic0": False, "vmnic1": False, "vmnic2": False})
    events = [link(45, "vmnic1", False), link(40, "vmnic2", True), link(30, "vmnic0", True), link(25, "vmnic0", False)]
    group = link_groups(dataset, events)["vmnic0"]
    assert group["metrics"]["uplinks_left"] == 1
    assert group["metrics"]["uplinks_left_basis"] == "链路事件" and group["priority"] == "P3"


def test_unknown_peer_state_is_only_p3_and_records_estimate():
    dataset = fixture_dataset()
    switch_snapshot(dataset, ["vmnic0", "vmnic1"], {"vmnic0": True})
    group = link_groups(dataset, [link(35, "vmnic0", False), link(30, "vmnic0", True)])["vmnic0"]
    assert group["metrics"]["unresolved"] is True and group["priority"] == "P3"
    assert "按 1 处理" in group["metrics"]["uplinks_left_basis"]


def test_unconnected_non_uplink_and_host_wide_drops_are_distinct_exclusions():
    dataset = fixture_dataset()
    switch_snapshot(dataset, ["vmnic0", "vmnic1", "vmnic2"], {"vmnic0": False, "vmnic1": False, "vmnic2": True, "vmnic3": False})
    events = [link(31, "vmnic0", False), link(31, "vmnic1", False), link(30, "vmnic0", True), link(30, "vmnic1", True),
              link(15, "vmnic2", True), link(14, "vmnic3", True)]
    groups = link_groups(dataset, events)
    assert all(row["priority"] is None for row in groups.values())
    assert groups["vmnic0"]["metrics"]["uplink_evidence"]["host_wide_down_count"] == 1
    assert groups["vmnic2"]["metrics"]["uplink_evidence"]["vmnic_never_up"] is True
    assert groups["vmnic3"]["metrics"]["uplink_evidence"]["vmnic_is_uplink"] is False


def test_tx_hang_upgrades_only_same_host_and_is_merged_once():
    dataset = fixture_dataset()
    second = DeepEntity(type="HostSystem", stable_id="fixture-other", display_ref="另一主机")
    devices = [{"physical_nic": f"vmnic{index}", "driver_name": "ntg3", "driver_version": "4.1.10"} for index in range(2)]
    for host in (HOST, second):
        dataset.records.append(record(dataset, host, "hardware", {"devices": devices}, rule="HARD-DEEP-002"))
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkwarning")
    when = (END - timedelta(hours=1)).isoformat()
    stream.feed(f"{when} vmnic0: TX hang detected on TX queue", 34)
    dataset.records.append(log_record(HOST, "vmkwarning", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture"))

    result = DeepAnalyzer().analyze(dataset)

    diag = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.knowledge_rules")
    assert diag["rules"]["KB-NET-008"]["groups"][0]["status"] == "superseded"
    assert [row["display_priority"] for row in [finding.model_dump() for finding in result.findings] if row["rule_id"] == "knowledge.net-012"].count("P2") == 2
    cards = {row.display_priority: row for row in result.report.findings if row.rule_id == "knowledge.net-012"}
    assert set(cards) == {"P2", "P3"}
    finding = cards["P2"]
    assert len(finding.occurrences) == len(cards["P3"].occurrences) == 2
    assert len(finding.related_occurrences) == 1 and finding.related_occurrences[0].count == 1
    assert "发送卡死并被驱动重置 1 次" in finding.fact
    view_cards = {row["level"]: row for row in build_deep_view(result, dataset)["findings"] if row["title"] == finding.title}
    assert view_cards["P2"]["objectsSummary"] == f"{HOST.display_ref} / vmnic0、vmnic1"
    assert view_cards["P3"]["objectsSummary"] == f"{second.display_ref} / vmnic0、vmnic1"
