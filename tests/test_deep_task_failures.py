from datetime import timedelta
from types import SimpleNamespace as NS

from test_deep_knowledge_rules import END, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity, DeepResultStatus
from vstacklens.deep.history_records import compact_task
from vstacklens.reports.deep_view import build_deep_view


def test_compact_task_preserves_description_and_managed_method_name():
    task = NS(name=NS(info=NS(name="CreateSnapshot_Task")), descriptionId="VirtualMachine.createSnapshot",
              entity=NS(_moId="vm-test"), entityName="示例工作负载")
    compact = compact_task(task)
    assert compact.name == "CreateSnapshot_Task" and compact.descriptionId == "VirtualMachine.createSnapshot"
    assert compact.entity._moId == "vm-test" and compact.entityName == "示例工作负载"


def test_repeated_failures_use_task_type_and_object_and_unknowns_are_separate():
    dataset = fixture_dataset()
    target = DeepEntity(type="Environment", stable_id="vcenter", display_ref="示例环境")
    tasks = [
        {"description_id": "VirtualMachine.createSnapshot", "name": "task", "entity": "工作负载甲",
         "timestamp": (END - timedelta(days=index + 1)).isoformat(), "task_key": f"task-{index}"}
        for index in range(3)
    ]
    tasks.extend([
        {**tasks[0], "task_key": "other-target", "entity": "工作负载乙"},
        {**tasks[0], "task_key": "different-operation", "description_id": "VirtualMachine.relocate"},
        {**tasks[0], "task_key": "no-operation", "description_id": ""},
    ])
    source = record(dataset, target, "task", {"failed_count": len(tasks)}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=tasks, coverage_complete=True)
    dataset.records = [source]

    result = DeepAnalyzer().analyze(dataset)

    [finding] = [row for row in result.report.findings if row.rule_id == "TASK-DEEP-001"]
    [occurrence] = finding.occurrences
    assert occurrence.object_name == "创建虚拟机快照（工作负载甲）" and occurrence.count == 3 and finding.display_priority == "P3"
    assert result.report.unidentified_task_failures == 1
    assert "资料不足" in build_deep_view(result, dataset)["summary"]["task_limit"]

    source.metadata["failed_tasks"] = [tasks[-1]]
    result = DeepAnalyzer().analyze(dataset)
    [rule] = [row for row in result.rule_results if row.rule_id == "TASK-DEEP-001"]
    assert rule.status == DeepResultStatus.INSUFFICIENT_DATA
    assert not any(row.rule_id == "TASK-DEEP-001" for row in result.report.findings)


def test_task_capture_keeps_initiator_and_localized_fault_without_an_extra_request():
    from vstacklens.deep.history_records import task_failure_fields

    reason = type("TaskReasonUser", (), {"userName": "示例操作者"})()
    task = NS(state="error", reason=reason, error=NS(localizedMessage="存储无法访问"))
    values = {"initiator_type": "user", "initiator_name": "示例操作者", "error_message": "存储无法访问"}
    assert task_failure_fields(compact_task(task)) == task_failure_fields(task) == values
    assert task_failure_fields(compact_task(NS(state="error"))) == {}


def test_task_types_are_exclusive_and_migration_evidence_reaches_its_vm():
    dataset = fixture_dataset()
    target = DeepEntity(type="Environment", stable_id="fixture-center", display_ref="示例中心")
    patch = "com.vmware.vcIntegrity.SigUpdateTask"
    tasks = []

    def add(name, entity, stamp, **details):
        tasks.append({"task_key": str(len(tasks)), "description_id": name, "entity": entity, "timestamp": stamp.isoformat(), **details})

    for day in (1, 2, 3):
        add(patch, "中心", END - timedelta(days=day))
    add("com.vmware.vcIntegrity.lifecycle.SyncDepotsTask", "中心", END - timedelta(days=10))
    add("com.vmware.vcIntegrity.lifecycle.SyncDepotsTask", "中心", END - timedelta(days=9))
    for index in range(5):
        method = "HttpNfcLease.pullFromUrls" if index % 2 == 0 else "ResourcePool.ImportVAppLRO"
        add(method, "" if index % 2 == 0 else "模板", END - timedelta(days=4, hours=6 - index))
    for index in range(4):
        add("VirtualMachine.reconfigure", "示例应用", END - timedelta(days=2, minutes=index))
    add("Drm.ExecuteVMotionLRO", "另一个虚拟机", END - timedelta(hours=1),
        entity_id="known-vm", entity_type="VirtualMachine", error_message="Unable to access file")
    add("task", "", END - timedelta(hours=2))
    source = record(dataset, target, "task", {"failed_count": len(tasks)}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=tasks, coverage_complete=True)
    dataset.records = [source]

    result = DeepAnalyzer().analyze(dataset)
    cards = {row.title: row for row in result.report.findings}
    assert cards["补丁库无法自动更新"].display_priority == "P3"
    assert cards["补丁库无法自动更新"].occurrences[0].count == 3
    assert cards["虚拟机迁移失败"].entities[0].stable_id == "known-vm"
    assert cards["虚拟机迁移失败"].occurrences[0].detail == "无法访问虚拟机配置或存储文件"
    history = {row.title: row for row in result.report.historical_attention}
    assert history["补丁库无法自动更新"].display_priority is None
    assert history["补丁库无法自动更新"].occurrences[0].count == 2
    assert history["人工操作反复失败"].occurrences[0].count == 4
    assert sum(row.count for row in history["操作期间多项任务失败"].occurrences) == 5
    assert any("未记录对象" in row.object_name for row in history["操作期间多项任务失败"].occurrences)
    assert result.report.unidentified_task_failures == 1
    log = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.task_failure_groups")
    assert len(log["assignments"]) == len(tasks)


def test_manual_task_recovery_has_one_summary_and_keeps_each_objects_basis():
    dataset = fixture_dataset()
    target = DeepEntity(type="Environment", stable_id="fixture-center", display_ref="示例环境")
    tasks = [
        {"description_id": "VirtualMachine.reconfigure", "entity": name,
         "timestamp": (END - timedelta(days=days, minutes=index)).isoformat()}
        for name, days in (("旧任务对象", 8), ("近期任务对象", 2)) for index in range(3)
    ]
    source = record(dataset, target, "task", {"failed_count": 6}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=tasks, coverage_complete=True)
    dataset.records = [source]
    result = DeepAnalyzer().analyze(dataset)
    [card] = build_deep_view(result, dataset)["historical_attention"]
    assert card["recovery"] == "每项失败都只发生在 1 天内，没有跨天重复。"
    details = dict(card["object_records"])
    assert "最近 7 天没有记录到失败" in details["修改虚拟机配置（旧任务对象）"]
    assert "最近一次在 7 天内" in details["修改虚拟机配置（近期任务对象）"]


def test_multiple_attempts_on_one_day_do_not_publish_an_automatic_task_card():
    dataset = fixture_dataset()
    environment = DeepEntity(type="Environment", stable_id="fixture-center", display_ref="示例环境")
    tasks = [
        {"description_id": "com.vmware.vcIntegrity.lifecycle.SyncDepotsTask", "entity": "示例中心",
         "timestamp": (END - timedelta(days=1, minutes=index)).isoformat()} for index in range(4)
    ]
    source = record(dataset, environment, "task", {"failed_count": 4}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=tasks, coverage_complete=True)
    dataset.records = [source]
    result = DeepAnalyzer().analyze(dataset)
    assert not result.report.findings and not result.report.historical_attention
    diagnosis = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.task_failure_groups")
    assert diagnosis["classifications"] == {"automatic": 4}
    assert all(row["report_visible"] is False and "仅在 1 个日期失败" in row["basis"] for row in diagnosis["assignments"])
