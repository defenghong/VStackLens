from datetime import timedelta

import pymupdf

from test_deep_kb_presence import DATASTORE
from test_deep_knowledge_rules import END, HOST, fixture_dataset, record
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.customer_meanings import MEANINGS
from vstacklens.deep.contracts import DeepEntity
from vstacklens.reports.deep_inspection import render_deep_pdf
from vstacklens.reports.deep_view import build_deep_view


def raw_event(stamp, key, identifier, message, *entities):
    return {
        "timestamp": stamp.isoformat(), "event_key": key, "event_type": identifier, "message": message,
        "objects": [{"type": entity.type, "id": entity.stable_id, "name": entity.display_ref} for entity in entities],
    }


def test_recovered_datastore_is_in_history_instead_of_action_table(tmp_path):
    dataset = fixture_dataset()
    dataset.records = [record(dataset, DATASTORE, "config", {
        "mounts": [{"host": HOST.display_ref, "mounted": True, "accessible": True}],
    })]
    stamp = END - timedelta(days=20)
    dataset.raw_events = [raw_event(stamp, 1, "esx.problem.vmfs.heartbeat.timedout", "datastore 共享存储", HOST, DATASTORE)]
    result = DeepAnalyzer().analyze(dataset)
    [item] = result.report.historical_attention
    assert item.display_priority is None and item.still_present is False
    assert item.first_occurred_utc == item.last_occurred_utc == stamp.isoformat()
    view = build_deep_view(result, dataset)
    assert not view["findings"] and view["statistics"]["handle"] == 0
    assert view["historical_attention"][0]["state"] == "采集时已恢复"
    assert view["historical_attention"][0]["recovery"] == "采集时该数据存储已挂载且可访问"
    assert "历史关注 1 项" in view["summary"]["conclusion"]
    pdf = render_deep_pdf(view, tmp_path / "history.pdf")
    with pymupdf.open(pdf) as document:
        printed = "".join(page.get_text() for page in document)
    assert "历史关注" in printed and "采集时已恢复" in printed and "处理顺序" not in printed


def test_historical_drs_keeps_symptom_impact_and_recovery_basis_separate():
    assert {rule.rule_id for rule in BUILTIN_DEEP_RULES} <= set(MEANINGS)
    dataset = fixture_dataset()
    stamp = END - timedelta(days=8)
    dataset.raw_events = [raw_event(stamp, 1, "vim.event.DrsResourceConfigureFailedEvent", "", HOST)]
    result = DeepAnalyzer().analyze(dataset)
    [finding] = build_deep_view(result, dataset)["historical_attention"]
    assert "DRS 调度异常" in finding["symptom"] and "1 次" in finding["symptom"]
    assert "负载失衡" in finding["meaning"] and "次" not in finding["meaning"]
    assert "核对" in finding["advice"] and "最近 7 天" in finding["recovery"]
    assert finding["state"] == "历史记录"

    dataset.raw_events[0]["timestamp"] = (END - timedelta(hours=1)).isoformat()
    view = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)
    assert view["findings"][0]["meaning"] == finding["meaning"] and view["findings"][0]["advice"]


def test_current_alarm_snapshot_overrides_a_recent_event():
    dataset = fixture_dataset()
    vm = DeepEntity(type="VirtualMachine", stable_id="fixture-vm", display_ref="示例虚拟机")
    dataset.raw_events = [raw_event(
        END - timedelta(hours=2), 1, "vim.event.AlarmStatusChangedEvent", "Alarm '测试告警' changed from green to red", vm,
    )]
    snapshot = record(dataset, HOST, "inventory", {
        "coverage_complete": True, "alarms": [],
    }, selector={"inventory_kind": "triggered_alarms"})
    dataset.records = [snapshot]
    result = DeepAnalyzer().analyze(dataset)
    assert any(item.rule_id == "CL-DEEP-007" and item.still_present is False for item in result.report.historical_attention)
    snapshot.value["alarms"] = [{"object_id": vm.stable_id, "name": "测试告警", "active": True, "status": "red"}]
    result = DeepAnalyzer().analyze(dataset)
    assert any(item.rule_id == "CL-DEEP-007" and item.still_present is True for item in result.report.findings)


def test_alarm_report_counts_shared_events_once_and_separates_alarm_state_on_one_object():
    dataset = fixture_dataset()
    event_type = "vim.event.AlarmStatusChangedEvent"
    dataset.raw_events = [
        raw_event(END - timedelta(minutes=25 - index), index, event_type,
                  f"Alarm '时钟' changed from {old} to {new}", HOST)
        for index in range(20)
        for old, new in [("red", "green") if index % 2 else ("green", "red")]
    ]
    other_time = END - timedelta(minutes=2)
    dataset.raw_events.append(raw_event(other_time, 21, event_type, "Alarm '连通' changed from green to red", HOST))
    dataset.records = [record(dataset, HOST, "inventory", {
        "coverage_complete": True,
        "alarms": [{"object_id": HOST.stable_id, "name": "时钟", "active": True, "status": "red"}],
    }, selector={"inventory_kind": "triggered_alarms"})]

    result = DeepAnalyzer().analyze(dataset)

    assert {item.rule_id for item in result.findings} == {"CL-DEEP-007", "CL-DEEP-010"}
    [active] = result.report.findings
    assert (active.title, active.display_priority) == ("告警反复触发", "P2")
    assert len(active.entities) == len(active.occurrences) == 1
    assert active.occurrences[0].count == 20
    [recovered] = result.report.historical_attention
    assert recovered.title == "告警触发记录" and recovered.display_priority is None
    assert recovered.occurrences[0].count == 1 and recovered.last_occurred_utc == other_time.isoformat()


def test_distinct_alarms_at_the_same_time_keep_both_evidence_references():
    dataset = fixture_dataset()
    stamp = END - timedelta(hours=1)
    dataset.raw_events = [
        raw_event(stamp, key, "vim.event.AlarmStatusChangedEvent", f"Alarm '{name}' changed from green to red", HOST)
        for key, name in enumerate(("时钟", "连通"))
    ]

    [finding] = DeepAnalyzer().analyze(dataset).report.findings

    assert len({evidence.ref for evidence in finding.evidence}) == 2
    assert len(finding.occurrences) == 1 and finding.occurrences[0].count == 2


def test_customer_report_combines_same_rule_and_qualifies_nics_by_host():
    dataset = fixture_dataset()
    second = DeepEntity(type="HostSystem", stable_id="fixture-esxi-second", display_ref="另一台主机")
    for host, version in [(HOST, "4.1.10"), (second, "4.1.12")]:
        dataset.records.append(record(dataset, host, "hardware", {"devices": [
            {"driver_name": "ntg3", "driver_version": version, "physical_nic": "vmnic0"},
        ]}, rule="HARD-DEEP-002"))
    result = DeepAnalyzer().analyze(dataset)
    assert len([item for item in result.findings if item.rule_id == "knowledge.net-012"]) == 2
    assert len([item for item in result.report.findings if item.rule_id == "knowledge.net-012"]) == 1
    [item] = build_deep_view(result, dataset)["findings"]
    assert [row["name"] for row in item["objects"]] == [f"{HOST.display_ref} / vmnic0", f"{second.display_ref} / vmnic0"]
    assert all("驱动版本" in row[1] for row in item["object_records"])
