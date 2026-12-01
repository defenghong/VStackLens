"""Step 5 authorization, vendor rejection and durable retry coverage."""
from copy import deepcopy

import pytest
from pyVmomi import vim, vmodl

from vstacklens.disk_maintenance.executor import cli
from vstacklens.disk_maintenance.executor.engine import Engine
from vstacklens.disk_maintenance.executor.live_backend import LiveWriteBackend
from vstacklens.disk_maintenance.executor.operations import (
    ENTER, REMOVE, REMOVE_ACTION, REMOVE_MIGRATION_REJECTED, operation,
)
from vstacklens.disk_maintenance.executor.scenarios import ADDRESS, HOST, INSTANCE, OLD
from vstacklens.disk_maintenance.executor.simulation import SimTask
from vstacklens.disk_maintenance.executor.state import StepRecord
from vstacklens.disk_maintenance.model import ACCESS, FULL, now
from vstacklens.vsan_expansion.store.repository import write_json

from test_dm_live_backend import configured, method_calls, start as live_start
from test_scenarios import approval, approved_plan, called, start

OLD_TASK = "task-2118"
OLD_MESSAGE = f"A general system error occurred: {REMOVE_MIGRATION_REJECTED}."


@pytest.mark.parametrize("mode", [FULL, ACCESS])
def test_simulation_rejects_migration_at_gate_and_in_persisted_task(tmp_path, mode):
    engine = start(tmp_path, "S-01")
    assert engine.execute(stop_after=4).status == "requested_stop"
    run = engine.record
    run.status, run.step = "running", 5
    legacy = operation(run, REMOVE, side="old")
    legacy.parameters["maintenanceSpec"]["vsanMode"]["objectAction"] = mode
    dispatched = legacy.model_dump(mode="json")
    run.calls.append({"key": legacy.key, "operation": dispatched, "status": "reserved"})
    current = engine.backend.state.snapshot
    host = current.host(HOST)
    group = host.group(run.plan.target()[2].id)
    before = list(group.members)
    with pytest.raises(PermissionError, match="对象或参数"):
        engine.backend.apply(legacy, run, [(ADDRESS, INSTANCE)])
    assert legacy.key not in engine.backend.state.receipts

    # This is the persisted service-side Task shape from before the gate fix.
    engine.backend.state.receipts[legacy.key] = now()
    engine.backend.state.active_task = SimTask(op=legacy, remaining=1, total=1)
    engine.backend.advance_observation(run)
    assert engine.backend.state.active_task is None
    assert engine.backend.state.task_errors[legacy.key] == REMOVE_MIGRATION_REJECTED
    assert group.members == before and host.disk(OLD).group_id == group.id
    assert not engine.backend.verified(legacy, run, current)


def seed_legacy_failure(tmp_path, monkeypatch):
    fake, repo, engine = live_start(tmp_path)
    assert engine.execute(stop_after=4).status == "requested_stop"
    record = engine.record
    record.step, record.status = 5, "failed"
    record.steps["execute:5"] = StepRecord(started_at=now(), before=fake.observed())
    legacy = operation(record, REMOVE, side="old")
    legacy.parameters["maintenanceSpec"]["vsanMode"]["objectAction"] = FULL
    failed = {"key": legacy.key, "operation": legacy.model_dump(mode="json"), "status": "task_failed",
              "dispatch_at": now(), "receipt_at": now(), "task_id": OLD_TASK, "task_state": "error",
              "error": f"vmodl.fault.SystemError · {OLD_MESSAGE}"}
    record.calls.append(failed)
    raw = record.model_dump(mode="json", exclude={"removal_review"})
    write_json(engine.path, raw)
    default_task = fake._task_info

    def task_info(key):
        if key == OLD_TASK:
            fault = vmodl.fault.SystemError(reason=REMOVE_MIGRATION_REJECTED, msg=OLD_MESSAGE)
            return vim.TaskInfo(key=key, state="error", entity=fake.vc_host,
                                error=vmodl.LocalizedMethodFault(fault=fault, localizedMessage=OLD_MESSAGE))
        return default_task(key)

    monkeypatch.setattr(fake, "_task_info", task_info)
    return fake, repo, record.id, deepcopy(failed)


def load_live(fake, repo, record_id):
    record = repo.load_run(record_id)
    return Engine.load(repo, record_id, live_backend=LiveWriteBackend(repo, fake, record.plan))


def test_cli_replays_failed_step_five_once_and_keeps_both_attempts(tmp_path, monkeypatch, capsys):
    fake, repo, record_id, failed = seed_legacy_failure(tmp_path, monkeypatch)
    action = load_live(fake, repo, record_id).progress()["removal_action"]
    assert "已发 evacuateAllData" in action and "拟发 noAction" in action
    monkeypatch.setattr(cli, "_reader", lambda _: fake)
    args = ["--data-dir", str(repo.root), "execute", "--record", record_id, "--continue", "--live", "--poll-seconds", "0"]
    assert cli.main(args) == 1  # Stage 6 needs physical swap confirmation.
    output = capsys.readouterr().out
    r = repo.load_run(record_id)
    attempts = [row for row in r.calls if row.get("operation", {}).get("method") == REMOVE]
    assert len(attempts) == 2 and attempts[0] == failed
    assert attempts[1]["status"] == "verified" and attempts[1]["retry_of"] == OLD_TASK
    assert attempts[1]["retry_readback"]["state"] == "error" and attempts[1]["retry_readback"]["old_disk_in_group"]
    assert attempts[1]["retry_readback"]["source"] == "Task 对象" and not fake.history_filters
    assert attempts[1]["operation"]["parameters"]["maintenanceSpec"]["vsanMode"]["objectAction"] == REMOVE_ACTION
    assert fake.get_info.count(OLD_TASK) == 1 and len(method_calls(fake, REMOVE)) == 1 and len(method_calls(fake, ENTER)) == 1
    assert r.done(5) and r.step == 6 and r.status == "awaiting_swap" and "第 5 步已发 noAction" in output
    assert cli.main(args) == 1 and len(method_calls(fake, REMOVE)) == 1


@pytest.mark.parametrize("condition", [
    "disk_removed", "disk_changed", "left_maintenance", "running_task", "missing_task",
    "different_failure", "corrected_attempt_failed", "additional_task",
])
def test_step_five_does_not_resend_without_original_rejection_and_site(tmp_path, monkeypatch, condition):
    fake, repo, record_id, failed = seed_legacy_failure(tmp_path, monkeypatch)
    record = repo.load_run(record_id)
    host = fake.snapshot.host(HOST)
    if condition == "disk_removed":
        host.groups[0].members.remove(OLD)
    elif condition == "disk_changed":
        host.disk(OLD).serial = "foreign-disk"
    elif condition == "left_maintenance":
        host.maintenance = False
    elif condition == "running_task":
        monkeypatch.setattr(fake, "_task_info", lambda key: vim.TaskInfo(key=key, state="running"))
    elif condition == "missing_task":
        def missing(_):
            raise LookupError("old Task no longer available")
        monkeypatch.setattr(fake, "_task_info", missing)
    elif condition == "different_failure":
        record.calls[-1]["error"] = "vmodl.fault.SystemError · unrelated I/O error"
    elif condition == "corrected_attempt_failed":
        record.calls[-1]["operation"] = operation(record, REMOVE, side="old").model_dump(mode="json")
    else:
        record.calls.append({"key": failed["key"], "operation": failed["operation"], "status": "sent",
                             "dispatch_at": now(), "task_id": "task-pending"})
    repo.save_run(record)
    engine = load_live(fake, repo, record_id)
    assert engine.execute().status in {"failed", "blocked", "read_failed"}
    assert not method_calls(fake, REMOVE) and not engine.record.done(5)
    if condition in {"disk_removed", "disk_changed"}:
        assert "原" in engine.record.message or "成员" in engine.record.message
    elif condition == "left_maintenance":
        assert engine.record.maintenance_lost and "退出维护" in engine.record.message
    elif condition == "running_task":
        assert "尚未结束" in engine.record.message


def test_paused_corrected_task_resumes_without_a_third_dispatch(tmp_path, monkeypatch):
    fake, repo, record_id, _ = seed_legacy_failure(tmp_path, monkeypatch)
    engine = load_live(fake, repo, record_id)

    def pause_on_receipt(record):
        if record.calls[-1].get("retry_of") == OLD_TASK and record.calls[-1]["status"] == "sent":
            engine.request_pause()

    engine.on_update = pause_on_receipt
    assert engine.execute().status == "paused"
    assert len(method_calls(fake, REMOVE)) == 1
    engine = load_live(fake, repo, record_id)
    assert engine.execute().status == "awaiting_swap", engine.record.message
    assert len(method_calls(fake, REMOVE)) == fake.get_info.count(OLD_TASK) == 1


def test_retry_rechecks_membership_after_legacy_task_readback(tmp_path, monkeypatch):
    fake, repo, record_id, _ = seed_legacy_failure(tmp_path, monkeypatch)

    def removal_in_window(key):
        if key == OLD_TASK:
            fake.snapshot.host(HOST).groups[0].members.remove(OLD)

    fake.before_poll = removal_in_window
    engine = load_live(fake, repo, record_id)
    assert engine.execute().status == "blocked" and "容量成员与本步范围不一致" in engine.record.message
    assert not method_calls(fake, REMOVE)


def test_ensure_accessibility_reads_scoped_components_and_records_named_handoff(tmp_path, monkeypatch, capsys):
    fake, repo, _ = configured(tmp_path, "S-02")
    plan = approved_plan("S-02", ACCESS, current=fake.plan_snapshot())
    disk = fake.snapshot.host(HOST).disk(OLD)
    fake.component_payload = {"objects_on_disks": {disk.vsan_uuid: ["object-A"]},
                              "lsom_objects": {"component-A": {"content": {
                                  "diskUuid": disk.vsan_uuid, "compositeUuid": "object-A"}}}}
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    record = engine.execute()
    assert record.status == "awaiting_remove_review"
    assert engine.progress()["removal_action"] is None
    assert fake.component_reads == [[disk.vsan_uuid]]
    assert record.removal_review["observation"]["objects"] == {"object-A": ["component-A"]}
    assert record.plan.preview()["第 5 步移盘"]["objectAction"] is None
    monkeypatch.setattr(cli, "_reader", lambda _: fake)
    args = ["--data-dir", str(repo.root), "execute", "--record", record.id, "--continue", "--live", "--poll-seconds", "0"]
    assert cli.main(args + ["--reconfirm"]) == 1
    assert repo.load_run(record.id).status == "awaiting_remove_review"
    assert cli.main(args + ["--reconfirm", "--by", "现场工程师", "--note", "已核对组件，交接人工处置"]) == 1
    saved = repo.load_run(record.id)
    assert saved.status == "removal_handoff" and not saved.done(5)
    assert saved.removal_review["approval"]["by"] == "现场工程师"
    assert saved.removal_review["observation"]["objects"]["object-A"] == ["component-A"]
    assert "component-A" in capsys.readouterr().out
    assert cli.main(args) == 1 and not method_calls(fake, REMOVE)


def test_existing_maintenance_does_not_grant_step_five(tmp_path):
    engine = start(tmp_path, "S-18", ACCESS)
    assert engine.execute().status == "blocked"
    assert "并非本记录发起" in engine.record.message
    assert not called(engine, ENTER) and not called(engine, REMOVE)


def test_full_mode_readback_alone_does_not_grant_removal(tmp_path):
    fake, repo, engine = live_start(tmp_path)
    assert engine.execute(stop_after=4).status == "requested_stop"
    fake.snapshot.host(HOST).maintenance_mode = FULL
    record = engine.record
    record.calls[0]["task_state"] = "running"
    repo.save_run(record)
    stopped = load_live(fake, repo, record.id).execute()
    assert stopped.status == "blocked" and "Task" in stopped.message
    assert not method_calls(fake, REMOVE)
