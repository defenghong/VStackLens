"""Exercise expired vCenter Task references at the same read and write gates."""
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from pyVmomi import vim, vmodl

from vstacklens.disk_maintenance.executor import cli
from vstacklens.disk_maintenance.executor.live_backend import SAVED_REJECTION_NOTE
from vstacklens.disk_maintenance.executor.operations import ENTER, REMOVE, REMOVE_ACTION, operation
from vstacklens.disk_maintenance.executor.scenarios import HOST, OLD
from vstacklens.disk_maintenance.model import now
from vstacklens.disk_maintenance.readers.guard import READ_METHODS, READ_PROPERTIES, query, read_host_recent_tasks

from fake_vcenter import FakeVCenter, SECRET
from test_dm_live_backend import method_calls, start
from test_remove_maintenance import OLD_TASK, load_live, seed_legacy_failure


def seed_reserved_retry(tmp_path, monkeypatch):
    fake, repo, record_id, failed = seed_legacy_failure(tmp_path, monkeypatch)
    record = repo.load_run(record_id)
    record.status = "read_failed"
    op = operation(record, REMOVE, side="old")
    reserved = {"key": op.key, "operation": op.model_dump(mode="json"), "status": "reserved",
                "retry_of": OLD_TASK, "started_at": now()}
    record.calls.append(reserved)
    repo.save_run(record)
    fake.expired_tasks.add(OLD_TASK)
    return fake, repo, record_id, failed, deepcopy(reserved)


@pytest.mark.parametrize("retrieval", ["history", "empty_history", "history_denied"])
def test_uses_existing_reservation_for_expired_task(tmp_path, monkeypatch, capsys, retrieval):
    fake, repo, record_id, failed, reserved = seed_reserved_retry(tmp_path, monkeypatch)
    queued = datetime.fromisoformat(failed["dispatch_at"])
    if retrieval == "history":
        fake.history = [vim.TaskInfo(key=f"known-{i}", state="success", entity=fake.vc_host, queueTime=queued)
                        for i in range(64)]
        info = fake._task_info(OLD_TASK)
        info.queueTime = queued
        fake.history.append(info)
        expected_source = "任务历史"
    else:
        expected_source = "保存的失败回执"
        if retrieval == "history_denied":
            fake.history_read_error = vim.fault.NoPermission(msg="no access " + SECRET)
    # An identified, unrelated active task is not a storage operation.
    fake.recent_task_ids = ["network-task"]
    fake.recent_task_info["network-task"] = vim.TaskInfo(
        key="network-task", state="running", descriptionId="HostSystem.updateDateTime")

    monkeypatch.setattr(cli, "_reader", lambda _: fake)
    argv = ["--data-dir", str(repo.root), "execute", "--record", record_id, "--continue", "--live", "--poll-seconds", "0"]
    assert cli.main(argv) == 1  # Stage 6 waits for the physical swap.
    output = capsys.readouterr().out
    result = repo.load_run(record_id)
    attempts = [row for row in result.calls if row.get("operation", {}).get("method") == REMOVE]
    assert result.status == "awaiting_swap" and result.done(5) and len(attempts) == 2
    assert attempts[0] == failed
    updated = attempts[1]
    assert updated["started_at"] == reserved["started_at"] and updated["operation"] == reserved["operation"]
    assert updated["retry_of"] == OLD_TASK and updated["status"] == "verified"
    receipt = updated["retry_readback"]
    assert receipt["source"] == expected_source and receipt["state"] == "error" and receipt["at"]
    assert receipt["recent_task"]["checked"] == 1
    assert len(method_calls(fake, REMOVE)) == 1 and len(method_calls(fake, ENTER)) == 1
    assert method_calls(fake, REMOVE)[0]["maintenanceSpec"].vsanMode.objectAction == REMOVE_ACTION
    spec, = fake.history_filters
    assert spec.entity.entity == fake.vc_host and spec.entity.recursion == "self"
    assert spec.time.timeType == "queuedTime"
    assert spec.time.beginTime == queued - timedelta(minutes=5) and spec.time.endTime == queued + timedelta(minutes=5)
    assert not fake.collectors and fake.destroy_attempts == fake.destroyed_collectors == ["history-1"]
    if retrieval != "history":
        assert SAVED_REJECTION_NOTE in output and receipt["note"] == SAVED_REJECTION_NOTE
        assert receipt["history_status"] == ("unavailable" if retrieval == "history_denied" else "not_found")
        assert SECRET not in receipt["history_summary"]
    else:
        assert "原移盘失败已从任务历史核实" in output and receipt["entity"] == HOST
    assert cli.main(argv) == 1 and len(method_calls(fake, REMOVE)) == 1


@pytest.mark.parametrize("problem,reason", [
    ("not_the_rejection", "回执不符"),
    ("wrong_host", "目标主机"),
    ("original_is_active", "Task 尚未结束"),
    ("storage_is_active", "移盘或存储相关 Task"),
    ("queued_disk_group", "移盘或存储相关 Task"),
    ("unidentified_task", "操作类型未读到"),
    ("recent_unknown", "近期 Task 未能核实"),
    ("after_read_group_changed", "容量成员"),
    ("reserved_has_receipt", "单次旧参数重试条件"),
    ("collector_cleanup_failed", "收集器未能释放"),
])
def test_expired_task_does_not_retry_with_inconsistent_evidence(tmp_path, monkeypatch, problem, reason):
    fake, repo, record_id, failed, _ = seed_reserved_retry(tmp_path, monkeypatch)
    if problem in {"not_the_rejection", "wrong_host", "original_is_active"}:
        info = fake._task_info(OLD_TASK)
        if problem == "not_the_rejection":
            info.error = vmodl.LocalizedMethodFault(fault=vmodl.fault.SystemError(reason="other failure"),
                                                   localizedMessage="another storage failure")
        elif problem == "wrong_host":
            info.entity = vim.HostSystem("other-host", fake)
        else:
            info.state = "running"
        fake.history = [info]
    elif problem in {"storage_is_active", "queued_disk_group", "unidentified_task"}:
        fake.recent_task_ids = ["other-task"]
        names = {"storage_is_active": "HostVsanSystem.removeDisk",
                 "queued_disk_group": "VsanDiskManagement.initializeDiskMappings", "unidentified_task": ""}
        fake.recent_task_info["other-task"] = vim.TaskInfo(
            key="other-task", state="queued" if problem == "queued_disk_group" else "running", descriptionId=names[problem])
        if problem == "queued_disk_group":
            fake.history = [fake._task_info(OLD_TASK)]
    elif problem == "recent_unknown":
        fake.recent_task_ids = TimeoutError("recentTask read timeout")
    elif problem == "after_read_group_changed":
        def change_on_task_read(key):
            if key == OLD_TASK:
                fake.snapshot.host(HOST).groups[0].members.remove(OLD)
        fake.before_poll = change_on_task_read
    elif problem == "reserved_has_receipt":
        record = repo.load_run(record_id)
        record.calls[-1]["task_id"] = "other-task"
        repo.save_run(record)
    else:
        fake.history_destroy_error = TimeoutError("DestroyCollector timed out")
    result = load_live(fake, repo, record_id).execute()
    assert result.status in {"blocked", "read_failed"} and reason in result.message
    assert not method_calls(fake, REMOVE) and not result.done(5)
    assert [row for row in result.calls if row.get("task_id") == OLD_TASK] == [failed]
    if problem == "collector_cleanup_failed":
        assert fake.destroy_attempts == ["history-1"]
    else:
        assert not fake.collectors and fake.destroy_attempts == fake.destroyed_collectors


@pytest.mark.parametrize("history_available", [True, False])
def test_other_saved_tasks_use_history_without_resending(tmp_path, history_available):
    fake, repo, engine = start(tmp_path)

    def pause_on_receipt(record):
        if record.calls and record.calls[-1].get("task_id"):
            engine.request_pause()

    engine.on_update = pause_on_receipt
    assert engine.execute(stop_after=3).status == "paused"
    record_id = engine.record.id
    issued = engine.record.calls[-1]
    task_id = issued["task_id"]
    fake.expired_tasks.add(task_id)
    if history_available:
        fake._effect("EnterMaintenanceMode_Task", fake.tasks[task_id]["arguments"])
        fake.history = [vim.TaskInfo(key=task_id, state="success", entity=fake.vc_host,
                                    queueTime=datetime.fromisoformat(issued["dispatch_at"]))]
    result = load_live(fake, repo, record_id).execute(stop_after=3)
    assert len(method_calls(fake, ENTER)) == 1 and not method_calls(fake, REMOVE)
    assert not fake.collectors and fake.destroyed_collectors == ["history-1"]
    saved = result.calls[-1]
    assert saved["task_readback"]["source"] == "任务历史" and saved["task_readback"]["task_id"] == task_id
    if history_available:
        assert result.status == "requested_stop" and result.done(3) and saved["status"] == "verified"
    else:
        assert result.status == "uncertain" and not result.done(3) and saved["status"] == "sent"
        assert saved["task_readback"]["history_status"] == "not_found"


def test_task_history_allowlist_is_exact_and_read_scope_is_narrow():
    expected_reads = {"RetrieveContent", "GetConfigInfoEx", "GetWitnessHosts", "QueryDiskMappings",
                      "QueryDisksForVsan", "QueryHostStatus", "RetrieveDiskPartitionInfo", "QueryBootDevices",
                      "QueryClusterHealthSummary", "QuerySyncingVsanObjectsSummary", "QuerySpaceUsage",
                      "QueryByRollupComplianceStatus", "GetResourceCheckStatus", "QueryObjectsOnPhysicalVsanDisk"}
    exceptions = {"CreateCollectorForTasks", "ReadNextTasks", "ReadPreviousTasks", "DestroyCollector"}
    assert READ_METHODS == expected_reads | exceptions
    assert READ_PROPERTIES == {"HostSystem.recentTask"}
    fake = FakeVCenter()
    end = datetime.now(UTC)
    window = vim.TaskFilterSpec.ByTime(timeType="queuedTime", beginTime=end - timedelta(minutes=10), endTime=end)
    criteria = vim.TaskFilterSpec(entity=vim.TaskFilterSpec.ByEntity(entity=fake.vc_host, recursion="self"), time=window)
    invalid = vim.TaskFilterSpec(entity=vim.TaskFilterSpec.ByEntity(entity=fake.vc_host, recursion="all"), time=window)
    with pytest.raises(PermissionError):
        query(fake.task_manager, "CreateCollectorForTasks", filter=invalid)
    with pytest.raises(PermissionError):
        query(fake.task_manager, "CreateCollectorForTasks", filter=vim.TaskFilterSpec(entity=criteria.entity))
    with pytest.raises(PermissionError):
        read_host_recent_tasks(fake.cluster)
    assert not fake.history_filters
    collector = query(fake.task_manager, "CreateCollectorForTasks", filter=criteria)
    try:
        assert list(query(collector, "ReadPreviousTasks", maxCount=1)) == []
        with pytest.raises(PermissionError):
            query(collector, "ReadNextTasks", maxCount=1024)
        for name in ("CreateTask", "Destroy_Task", "ResetCollector", "RewindCollector", "SetCollectorPageSize",
                     "CreateCollector", "ReadNext", "ReadPrev", "Remove"):
            with pytest.raises(PermissionError):
                query(collector, name)
    finally:
        query(collector, "DestroyCollector")
    assert not fake.collectors and not fake.calls
