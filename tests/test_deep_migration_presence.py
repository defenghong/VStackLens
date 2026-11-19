from datetime import timedelta
from types import SimpleNamespace as NS

from test_deep_historical_attention import raw_event
from test_deep_knowledge_rules import END, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.reports.deep_view import build_deep_view


VM = DeepEntity(type="VirtualMachine", stable_id="fixture-vm", display_ref="示例虚拟机")
OTHER = DeepEntity(type="VirtualMachine", stable_id="other-vm", display_ref=VM.display_ref)
FAIL = "vim.event.VmFailedMigrateEvent"
SUCCESS = "vim.event.DrsVmMigratedEvent"


def test_later_success_overrides_repeated_failures_only_for_the_same_vm():
    dataset = fixture_dataset()
    success = END - timedelta(hours=1)
    dataset.raw_events = [
        *(raw_event(END - timedelta(hours=4, minutes=index), index, FAIL, "Unable to access file [store]", VM) for index in range(3)),
        raw_event(success, 4, SUCCESS, "", VM),
        raw_event(END - timedelta(days=6), 5, FAIL, "target host network is unreachable", OTHER),
        raw_event(END - timedelta(days=9), 6, SUCCESS, "", OTHER),
    ]
    result = DeepAnalyzer().analyze(dataset)
    [active] = [row for row in result.report.findings if row.rule_id == "COMPUTE-DEEP-001"]
    assert active.display_priority == "P2" and active.entities == [OTHER]
    assert "目标主机网络不可达" in active.fact
    [history] = [row for row in result.report.historical_attention if row.rule_id == "COMPUTE-DEEP-001"]
    assert history.occurrences[0].count == 3 and history.occurrences[0].recovery_utc == success.isoformat()
    assert history.occurrences[0].recovery_note == "之后已成功迁移"
    assert any("之后已成功迁移" in line[1] for row in build_deep_view(result, dataset)["historical_attention"] for line in row["object_records"])


def test_older_migration_failure_without_a_later_result_is_historical():
    dataset = fixture_dataset()
    dataset.raw_events = [raw_event(END - timedelta(days=8), 1, FAIL, "", VM)]
    result = DeepAnalyzer().analyze(dataset)
    assert not any(row.rule_id == "COMPUTE-DEEP-001" for row in result.report.findings)
    [card] = build_deep_view(result, dataset)["historical_attention"]
    assert card["state"] == "历史记录" and "最近 7 天" in card["recovery"]


def test_migration_task_success_is_saved_and_can_recover_incomplete_event_history():
    collector = PyVmomiDeepCollector("fixture.invalid", "readonly", "dummy")
    success = END - timedelta(minutes=15)
    task = NS(info=NS(state="success", descriptionId="VirtualMachine.relocate", key="fixture-task", entity=NS(_moId="fixture-ref"), completeTime=success))
    [task_record] = collector._task_history_records(
        NS(taskManager=NS(recentTask=[task])), "fixture", END.isoformat(), entities={"fixture-ref": VM},
    )
    assert task_record.metadata["successful_migrations"] == [
        {"entity_id": VM.stable_id, "timestamp": success.isoformat(), "task_key": "fixture-task"},
    ]
    dataset = fixture_dataset()
    dataset.raw_events = [raw_event(END - timedelta(hours=1), 1, FAIL, "", VM)]
    dataset.collection_log = [{"action": "event.history", "degraded": True}]
    result = DeepAnalyzer().analyze(dataset)
    assert not any(row.rule_id == "COMPUTE-DEEP-001" for row in result.report.findings)
    task_record.dataset_id = dataset.dataset_id
    dataset.records = [task_record]
    result = DeepAnalyzer().analyze(dataset)
    assert any(row.rule_id == "COMPUTE-DEEP-001" for row in result.report.historical_attention)
