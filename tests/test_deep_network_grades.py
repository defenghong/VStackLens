from datetime import timedelta

import pytest

from test_deep_kb_uplinks import switch_snapshot
from test_deep_knowledge_rules import END, HOST, fixture_dataset, history_row, record
from vstacklens.deep.kb_analysis import evaluate_knowledge
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record


def _reset_logs(dataset, rows):
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkernel")
    for index, (stamp, target) in enumerate(rows, 1):
        stream.feed(f"{stamp.isoformat()} Uplink: Queue 0 of device {target} stuck, resetting the device", index)
    dataset.records.append(log_record(HOST, "vmkernel", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture"))


def _groups(result, identifier):
    return result.diagnostics["rules"][identifier]["groups"]


@pytest.mark.parametrize("current_down,age,priority", [(True, 1, "P2"), (False, 1, "P1"), (False, 8, None)])
def test_connectivity_current_outage_is_p2_and_recent_recovered_events_keep_count_grade(current_down, age, priority):
    dataset = fixture_dataset()
    switch_snapshot(dataset, ["vmnic0", "vmnic1"], {"vmnic0": current_down, "vmnic1": current_down})
    events = []
    for index in range(3):
        when = END - timedelta(days=age, hours=index + 1)
        events += [
            history_row(when, "esx.problem.net.connectivity.lost", "vSwitch0"),
            history_row(when + timedelta(minutes=2), "esx.clear.net.connectivity.restored", "vSwitch0"),
        ]
    result = evaluate_knowledge(dataset, events)
    [group] = _groups(result, "KB-NET-005")
    assert group["priority"] == priority and group["metrics"]["count_window"]["count"] == (3 if age == 1 else 0)


@pytest.mark.parametrize("ports,states,priority", [
    (["vmnic0", "vmnic1"], {"vmnic0": True, "vmnic1": False}, "P2"),
    (["vmnic0", "vmnic1", "vmnic2"], {"vmnic0": True, "vmnic1": False, "vmnic2": False}, "P3"),
    (["vmnic1"], {"vmnic0": True, "vmnic1": False}, None),
])
def test_flapping_disabled_nic_uses_its_current_uplink_redundancy(ports, states, priority):
    dataset = fixture_dataset()
    switch_snapshot(dataset, ports, states)
    result = evaluate_knowledge(dataset, [history_row(END - timedelta(hours=1), "esx.problem.net.vmnic.linkstate.flapping", "vmnic0")])
    [group] = _groups(result, "KB-NET-006")
    assert group["priority"] == priority


def test_one_or_two_resets_per_nic_do_not_inherit_another_nics_count():
    dataset = fixture_dataset()
    _reset_logs(dataset, [(END - timedelta(hours=index + 1), nic) for nic in ("vmnic0", "vmnic1") for index in range(2)])
    result = evaluate_knowledge(dataset, [])
    groups = _groups(result, "KB-NET-008")
    assert len(groups) == 2 and all(group["metrics"]["count_7d"] == 2 and group["priority"] is None for group in groups)
    assert len(result.historical_attention) == 2


def test_pci_resets_map_only_to_a_unique_nic_on_the_same_host():
    dataset = fixture_dataset()
    dataset.records = [record(dataset, HOST, "hardware", {"devices": [
        {"physical_nic": "vmnic4", "pci_address": "0000:19:00.0"},
    ]}, rule="HARD-DEEP-002")]
    _reset_logs(dataset, [(END - timedelta(hours=index + 1), target) for index, target in enumerate(["vmnic4", "0000:19:00.0", "19:00.0"])])
    result = evaluate_knowledge(dataset, [])
    [group] = _groups(result, "KB-NET-008")
    assert group["object"] == "vmnic4" and group["metrics"]["count_7d"] == 3 and group["priority"] == "P3"


@pytest.mark.parametrize("nic,minutes,state,priority", [("vmnic4", 0, "down", "P2"), ("vmnic5", 0, "down", None),
                                                     ("vmnic4", 2, "down", None), ("vmnic4", 0, "up", None)])
def test_reset_escalation_needs_same_nic_time_and_link_direction(nic, minutes, state, priority):
    dataset = fixture_dataset()
    when = END - timedelta(hours=1)
    _reset_logs(dataset, [(when, "vmnic4")])
    kind = "problem" if state == "down" else "clear"
    events = [history_row(when + timedelta(minutes=minutes), f"esx.{kind}.net.vmnic.linkstate.{state}", nic)]
    result = evaluate_knowledge(dataset, events)
    [group] = _groups(result, "KB-NET-008")
    assert group["priority"] == priority


def test_unresolved_pci_uses_host_group_without_borrowing_a_link_event():
    dataset = fixture_dataset()
    _reset_logs(dataset, [(END - timedelta(hours=index + 1), "0000:19:00.0") for index in range(3)])
    result = evaluate_knowledge(dataset, [history_row(END - timedelta(hours=1), "esx.problem.net.vmnic.linkstate.down", "vmnic4")])
    [group] = _groups(result, "KB-NET-008")
    assert group["object"] == HOST.display_ref and group["priority"] == "P3"
    assert "按主机汇总" in group["metrics"]["nic_grouping"]
