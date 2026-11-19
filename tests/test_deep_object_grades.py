from datetime import timedelta

from test_deep_historical_attention import raw_event
from test_deep_knowledge_rules import END, HOST, fixture_dataset, record
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.deep.customer_text import customer_finding
from vstacklens.deep.finding_groups import customer_groups


def test_snapshot_retention_at_least_seven_days_has_the_same_grade_per_object():
    dataset = fixture_dataset()
    for label, days in (("示例甲", 120), ("示例乙", 7), ("示例丙", 45), ("证据不足", 180)):
        vm = DeepEntity(type="VirtualMachine", stable_id=label, display_ref=label)
        row = record(dataset, vm, "config", days, rule="VM-DEEP-001")
        row.finding = True
        if label == "证据不足":
            row.window.completeness = 0
        dataset.records.append(row)
    result = DeepAnalyzer().analyze(dataset)
    snapshots = [row for row in result.findings if row.rule_id == "VM-DEEP-001"]
    cards = {row.display_priority: customer_finding(row) for row in customer_groups(snapshots)}
    assert set(cards) == {"P2"} and {obj.display_ref for obj in cards["P2"].entities} == {"示例甲", "示例乙", "示例丙"}
    assert "3 台" in cards["P2"].fact and "120 天" in cards["P2"].fact
    assert {row.display_priority for row in cards["P2"].occurrences} == {"P2"}


def test_old_link_flap_on_one_nic_does_not_inherit_another_nics_recent_window():
    dataset = fixture_dataset()
    rule = next(item for item in BUILTIN_DEEP_RULES if item.rule_id == "NET-DEEP-001")
    dataset.raw_events = [
        raw_event(END - timedelta(days=days, hours=1) + timedelta(seconds=index), f"{nic}-{index}",
                  "LinkEvent", f"{nic} link {'up' if index % 2 else 'down'}", HOST)
        for nic, days in (("vmnic0", 8), ("vmnic1", 1)) for index in range(8)
    ]
    result = DeepAnalyzer().analyze(dataset, rules=(rule,))
    [current] = result.report.findings
    [previous] = result.report.historical_attention
    assert current.occurrences[0].object_name == "vmnic1"
    assert previous.occurrences[0].object_name == "vmnic0" and previous.display_priority is None
