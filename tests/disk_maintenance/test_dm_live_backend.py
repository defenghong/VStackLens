from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json

import pytest
from pyVmomi import vim

from vstacklens.disk_maintenance.executor.engine import Engine
from vstacklens.disk_maintenance.executor import cli
from vstacklens.disk_maintenance.executor.live_backend import LiveWriteBackend
from vstacklens.disk_maintenance.executor.operations import ADD, CANDIDATES, CLEAR, ENTER, EXIT, HEALTH, LED_OFF, LED_ON, REMOVE, REMOVE_ACTION, RESOURCE_CHECK, WHITELIST, operation
from vstacklens.disk_maintenance.executor.preflight import run_preflight, with_estimates
from vstacklens.disk_maintenance.executor.scenarios import HOST, NEW
from vstacklens.disk_maintenance.executor.state import Run, StepRecord
from vstacklens.disk_maintenance.model import ACCESS, FULL, digest, now
from vstacklens.disk_maintenance.store import Repository
from vstacklens.vsan_expansion.store.repository import write_json

from fake_vcenter import ADDRESS, INSTANCE, SECRET, FakeVCenter
from test_scenarios import approval, approved_plan


def configured(tmp_path, scenario="S-01"):
    fake = FakeVCenter(scenario)
    repo = Repository(tmp_path)
    repo.save_settings("构造操作员", [(ADDRESS, INSTANCE)])
    plan = approved_plan(scenario, current=fake.plan_snapshot())
    return fake, repo, plan


def start(tmp_path, scenario="S-01"):
    fake, repo, plan = configured(tmp_path, scenario)
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    return fake, repo, engine


def method_calls(fake, method):
    return [kw for name, _, kw in fake.calls if name == method.split(".")[-1]]


@pytest.mark.parametrize("serial_present", [True, False])
def test_live_full_flow_invokes_all_nine_native_contracts(tmp_path, serial_present):
    fake, repo, plan = configured(tmp_path, "S-06")
    if not serial_present:
        for disk in fake.snapshot.host(HOST).disks:
            disk.serial = "unavailable"
        plan = approved_plan("S-06", current=fake.plan_snapshot())
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    def check_persistence(task_id):
        row = next(r for r in repo.load_run(engine.record.id).calls if r.get("task_id") == task_id)
        assert row["dispatch_at"] and row["status"] == "sent"
    fake.before_poll = check_persistence
    assert engine.execute().status == "awaiting_swap", engine.record.message
    assert not engine.progress()["candidates"] and engine.progress()["old_present"] is True
    assert engine.confirm_swap(approval()).status == "awaiting_swap"
    fake.swap()
    if not serial_present:
        fake.snapshot.host(HOST).disk(NEW).serial = "unavailable"
    assert engine.confirm_swap(approval()).status == "ready"
    assert engine.execute().status == "awaiting_new_disk", engine.record.message
    engine.confirm_new(NEW, approval(), clear=True, locate=True)
    assert engine.execute().status == "awaiting_exit", engine.record.message
    assert method_calls(fake, EXIT) == []
    assert engine.exit_maintenance(approval()).status == "completed", engine.record.message
    assert {n for n, _, _ in fake.calls} == {m.split(".")[-1] for m in WHITELIST}
    assert isinstance(method_calls(fake, ENTER)[0]["maintenanceSpec"], vim.host.MaintenanceSpec)
    remove = method_calls(fake, REMOVE)[0]
    assert len(remove["disk"]) == 1 and isinstance(remove["disk"][0], vim.host.ScsiDisk)
    assert remove["maintenanceSpec"].vsanMode.objectAction == REMOVE_ACTION
    assert method_calls(fake, ENTER)[0]["maintenanceSpec"].vsanMode.objectAction == FULL
    spec = method_calls(fake, ADD)[0]["spec"]
    assert isinstance(spec, vim.vsan.host.DiskMappingCreationSpec) and spec.host == fake.vc_host
    assert [d.canonicalName for d in spec.cacheDisks] == ["naa.sim-cache"]
    assert [d.canonicalName for d in spec.capacityDisks] == [NEW]
    parts = method_calls(fake, CLEAR)[0]["spec"]
    assert isinstance(parts, vim.host.DiskPartitionInfo.Specification)
    assert parts.partitionFormat == "gpt" and list(parts.partition) == []
    assert method_calls(fake, HEALTH) == [{"cluster": fake.cluster, "includeObjUuids": True, "fetchFromCache": False}]
    assert method_calls(fake, LED_OFF)[0]["scsiDiskUuids"] == ["scsi-" + NEW]
    assert engine.record.acceptance["模式"] == "真实维护"


@pytest.mark.parametrize("variant", ["address", "uuid", "host", "disk", "group", "params", "method", "step", "maintenance", "intent", "candidate"])
def test_s20_shared_gate_refuses_before_any_sdk_write(tmp_path, variant):
    fake, repo, plan = configured(tmp_path)
    plan = plan.seal_input(repo.operator)
    backend = LiveWriteBackend(repo, fake, plan)
    run = Run.new(plan, repo.operator, "live")
    run.status, run.step, run.maintenance_owned = "running", 5, True
    fake.snapshot.host(HOST).maintenance = True
    fake.snapshot.host(HOST).maintenance_mode = plan.migration
    for step in range(1, 5):
        run.steps[f"execute:{step}"] = StepRecord(started_at=now(), ended_at=now(), before=plan.baseline,
                                                 after=fake.plan_snapshot())
    enter = operation(run, ENTER).model_copy(update={"step": 3})
    run.calls.append(dict(key=enter.key, operation=enter.model_dump(mode="json"), status="verified",
                          dispatch_at=now(), readback_at=now(), task_id="task-enter", task_state="success"))
    op = operation(run, REMOVE, side="old")
    registry = [(ADDRESS, INSTANCE)]
    if variant == "address":
        registry = [("other.invalid", INSTANCE)]
    elif variant == "uuid":
        registry = [(ADDRESS, "wrong-id")]
    elif variant == "host":
        op.target["host_id"] = "other-host"
    elif variant == "disk":
        op.target["disk"]["device_uuid"] = "other-disk"
    elif variant == "group":
        op.target["group_id"] = "other-group"
    elif variant == "params":
        op.parameters["maintenanceSpec"]["vsanMode"]["objectAction"] = FULL
    elif variant == "method":
        op.method = "HostVsanSystem.RemoveDiskMapping_Task"
    elif variant == "step":
        op.step = 7
    elif variant == "maintenance":
        fake.snapshot.host(HOST).maintenance = False
    elif variant == "candidate":
        op.method = next(iter(CANDIDATES))
    if variant != "intent":
        run.calls.append(dict(key=op.key, operation=op.model_dump(mode="json"), status="reserved"))
    before = digest(fake.snapshot)
    with pytest.raises(PermissionError):
        backend.apply(op, run, registry, save=lambda: None, checkpoint=lambda: None)
    assert fake.calls == [] and digest(fake.snapshot) == before


@pytest.mark.parametrize("native_mapping,expected", [(True, "requested_stop"), (False, "blocked")])
def test_lost_old_disk_only_uses_verified_mapping_or_stops(tmp_path, native_mapping, expected):
    fake, _, engine = start(tmp_path, "S-04")
    fake.hide_old_map = not native_mapping
    assert engine.execute(stop_after=5).status == expected, engine.record.message
    if native_mapping:
        assert method_calls(fake, REMOVE)[0]["disk"][0].canonicalName == "naa.sim-old"
    else:
        assert "默认关闭" in engine.record.message and not method_calls(fake, REMOVE)
    assert all(row[0] != "RemoveDiskEx" for row in fake.calls)


def test_resume_known_task_after_pause_never_sends_again(tmp_path):
    fake, repo, engine = start(tmp_path)
    def pause_after_receipt(record):
        if record.step == 3 and any(call.get("task_id") for call in record.calls):
            engine.request_pause()
    engine.on_update = pause_after_receipt
    assert engine.execute(stop_after=3).status == "paused"
    r = repo.load_run(engine.record.id)
    assert r.calls[0]["task_id"] == "task-1" and r.calls[0]["status"] == "sent"
    assert fake.get_info == []
    with pytest.raises(PermissionError):
        Engine.load(repo, r.id)
    reopened = Engine.load(repo, r.id, live_backend=LiveWriteBackend(repo, fake, r.plan))
    assert reopened.execute(stop_after=3).status == "requested_stop", reopened.record.message
    assert len(method_calls(fake, ENTER)) == 1 and fake.get_info == ["task-1", "task-1"]
    assert reopened.record.maintenance_owned and reopened.record.last_read.host(HOST).maintenance is True


def test_uncertain_without_task_does_not_repeat_transport(tmp_path):
    fake, repo, engine = start(tmp_path)
    fake.drop_request = ENTER.split(".")[-1]
    assert engine.execute().status == "uncertain"
    assert engine.record.calls[0]["dispatch_at"] and not engine.record.calls[0].get("task_id")
    fake.drop_request = None
    r = repo.load_run(engine.record.id)
    again = Engine.load(repo, r.id, live_backend=LiveWriteBackend(repo, fake, r.plan))
    assert again.execute().status == "uncertain"
    assert "无法确认上一步是否已执行" in again.record.message
    assert len(method_calls(fake, ENTER)) == 1
    assert SECRET not in json.dumps(again.record.model_dump(mode="json"))


def test_cli_prints_live_task_progress_when_sync_unavailable(tmp_path, capsys):
    fake, _, engine = start(tmp_path)
    original_observed = fake.observed

    def observe():
        snapshot = original_observed()
        if fake.tasks:
            snapshot.sync = None
        return snapshot

    fake.observed = observe
    display = cli._progress_writer()

    def update(record):
        display(record)
        if any(call.get("task_progress") == 37 for call in record.calls):
            engine.request_pause()

    engine.on_update = update
    assert engine.execute(stop_after=3).status == "paused"
    assert "待同步 对象数未读到 / 未读到 · Task task-1 · 37%" in capsys.readouterr().out


def test_real_task_fault_preserves_original_without_credentials(tmp_path):
    fake, repo, engine = start(tmp_path)
    fake.task_fault = ENTER.split(".")[-1]
    assert engine.execute().status == "failed"
    item = engine.record.calls[-1]
    assert item["status"] == "task_failed" and "InvalidState" in item["error"]
    assert SECRET not in item["error"] and "admin-fixture" not in item["error"]
    assert repo.load_run(engine.record.id).calls[-1]["error"] == item["error"]
    assert "已发出步骤 3" in engine.progress()["actions"]
    assert len(fake.calls) == 1


@pytest.mark.parametrize("server_time_present", [True, False])
def test_real_repair_clock_uses_server_task_time_or_keeps_unknown(tmp_path, server_time_present):
    fake, repo, _ = configured(tmp_path, "S-02")
    plan = approved_plan("S-02", ACCESS, current=fake.plan_snapshot())
    real_task_info = fake._task_info
    server_time = datetime.now(UTC) - timedelta(minutes=75)
    def report(task_id):
        info = real_task_info(task_id)
        if info.state == "success" and server_time_present:
            info.completeTime = server_time
        return info
    fake._task_info = report
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    assert engine.execute(stop_after=3).status == "requested_stop"
    assert engine.record.calls[0]["server_completed_at"] == (server_time.isoformat() if server_time_present else None)
    progress = engine.progress()["repair"]
    if server_time_present:
        assert progress["remaining_seconds"] == 0 and progress["rebuild_possible"]
    else:
        assert progress is None


def test_gate_rereads_maintenance_after_saving_the_intent(tmp_path):
    fake, _, engine = start(tmp_path)
    assert engine.execute(stop_after=3).status == "requested_stop"
    def switch(record):
        if any(row.get("status") == "dispatching" and row["operation"]["method"] == LED_ON for row in record.calls):
            fake.snapshot.host(HOST).maintenance = False
    engine.on_update = switch
    assert engine.execute().status == "blocked"
    assert method_calls(fake, LED_ON) == [] and method_calls(fake, REMOVE) == []
    assert engine.record.calls[-1]["status"] == "rejected" and not engine.record.calls[-1].get("dispatch_at")
    assert engine.progress()["maintenance"] is False and engine.record.maintenance_lost


def test_real_undo_in_original_group_and_separate_exit(tmp_path):
    fake, _, engine = start(tmp_path)
    assert engine.execute(stop_after=5).status == "requested_stop"
    assert engine.undo(approval()).status == "awaiting_exit", engine.record.message
    assert len(method_calls(fake, ADD)) == 1 and method_calls(fake, EXIT) == []
    spec = method_calls(fake, ADD)[0]["spec"]
    assert spec.capacityDisks[0].canonicalName == "naa.sim-old"
    assert engine.exit_maintenance(approval()).status == "rolled_back"


def test_preflight_only_explicit_serial_pair_and_reason_on_repeat(tmp_path):
    fake, repo, plan = configured(tmp_path)
    backend = LiveWriteBackend(repo, fake, plan)
    assert fake.calls == []
    result = run_preflight(backend, approval(), interval=0)
    assert result.state == "completed", result.message
    requests = method_calls(fake, RESOURCE_CHECK)
    assert [kw["resourceCheckSpec"].maintenanceSpec.vsanMode.objectAction for kw in requests] == [FULL, ACCESS]
    assert all(kw["cluster"] == fake.cluster and list(kw["resourceCheckSpec"].entities) == [fake.node_uuid] for kw in requests)
    assert all(row["category"] == "预检（不改配置）" and row["task_id"] for row in result.calls)
    assert result.estimates[FULL].single_copy is None
    with pytest.raises(PermissionError, match="原因"):
        run_preflight(backend, approval(), interval=0)
    again = run_preflight(backend, approval(), interval=0, reason="上轮已超过复核时间")
    assert again.state == "completed" and len(method_calls(fake, RESOURCE_CHECK)) == 4
    assert repo.resource_history(plan.id)[-1].reason == "上轮已超过复核时间"
    prepared = with_estimates(plan, again)
    assert not prepared.migration_approval.confirmed


def test_busy_cluster_only_reads_existing_results(tmp_path):
    fake, _, plan = configured(tmp_path)
    fake.busy_reads = 3
    backend = LiveWriteBackend(Repository(tmp_path), fake, plan)
    result = run_preflight(backend, approval(), interval=0)
    assert result.state == "external_results" and "本次不再发出" in result.message
    assert set(result.estimates) == {FULL, ACCESS} and not result.calls and fake.calls == []


def test_preflight_host_already_maintained_does_not_send(tmp_path):
    fake, repo, plan = configured(tmp_path)
    fake.snapshot.host(HOST).maintenance = True
    result = run_preflight(LiveWriteBackend(repo, fake, plan), approval(), interval=0)
    assert "主机已在维护" in result.message and not fake.calls


@pytest.mark.parametrize("missing_node", [True, False])
def test_preflight_refuses_incomplete_node_scope_without_dispatch(tmp_path, missing_node):
    fake, repo, plan = configured(tmp_path)
    peer = next(host for host in fake.snapshot.hosts if host.id != HOST)
    peer.vsan_node_uuid = None if missing_node else fake.node_uuid.upper()
    result = run_preflight(LiveWriteBackend(repo, fake, plan), approval(), interval=0)
    assert result.state == "read_failed" and "节点 UUID" in result.message
    assert fake.calls == [] and result.calls == []


def test_cli_live_requires_explicit_flag_and_different_records_cannot_mix(tmp_path, monkeypatch, capsys):
    fake, repo, plan = configured(tmp_path)
    plan_file = write_json(tmp_path / "approved.json", plan.model_dump(mode="json"))
    requested = []
    def reader(args):
        requested.append(args.vcenter)
        return fake
    monkeypatch.setattr(cli, "_reader", reader)
    base = ["--data-dir", str(repo.root), "execute", "--plan", str(plan_file), "--stop-after", "3", "--poll-seconds", "0"]
    assert cli.main(base) == 1 and requested == [] and fake.calls == []
    assert cli.main(base + ["--live", "--vcenter", ADDRESS, "--user", "构造操作员"]) == 0
    assert requested == [ADDRESS] and len(method_calls(fake, ENTER)) == 1
    output = capsys.readouterr()
    assert "真实执行 vCenter" in output.out
    record_id = next((repo.root / "records").glob("*.json")).stem
    assert cli.main(["--data-dir", str(repo.root), "execute", "--record", record_id, "--continue"]) == 1
    assert requested == [ADDRESS] and len(fake.calls) == 1
