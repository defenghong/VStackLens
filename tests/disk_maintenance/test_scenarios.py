from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from vstacklens.disk_maintenance.checks.rules import migration_check
from vstacklens.disk_maintenance.executor.cli import main as cli
from vstacklens.disk_maintenance.executor.engine import Engine
from vstacklens.disk_maintenance.executor.operations import ADD, CLEAR, ENTER, EXIT, HEALTH, LED_ON, REMOVE, REMOVE_ACTION, RESCAN, operation
from vstacklens.disk_maintenance.executor.scenarios import ADDRESS, GIB, HOST, INSTANCE, NEW, OLD, SCENARIOS, fixture, preferred_target
from vstacklens.disk_maintenance.model import ACCESS, FULL, Approval, digest
from vstacklens.disk_maintenance.planning import create_plan
from vstacklens.disk_maintenance.planning.plan import PREPARATION
from vstacklens.disk_maintenance.store import Repository
from vstacklens.vsan_expansion.store.repository import write_json


def approved_plan(scenario, mode=FULL, *, current=None):
    plan = create_plan(current or fixture(scenario), host_id=HOST, disk_name=preferred_target(scenario), scenario=scenario)
    plan.migration = mode
    plan.replacement_method = "hot_swap"
    plan.preparation = {k: Approval(confirmed=True, party="客户", note="已核对构造准备项目")
                        for k, (required, _) in PREPARATION.items() if required}
    plan.migration_approval = Approval(confirmed=True, party="工程师", note="核对所选预估")
    plan.risks = {row.code: Approval(confirmed=True, note="演练工程师记录已有维护来源或现场定位依据")
                  for row in plan.required_findings() if row.grade == "confirm"}
    return plan


def start(tmp_path, scenario, mode=FULL, **kwargs):
    return Engine.start(Repository(tmp_path), approved_plan(scenario, mode), **kwargs)


def approval():
    return Approval(confirmed=True, by="演练工程师", note="核对本次演练范围")


def called(engine, method):
    return [row for row in engine.record.calls if row["operation"]["method"] == method and row["status"] != "rejected"]


def to_new(engine):
    assert engine.execute().status == "awaiting_swap"
    assert engine.confirm_swap(approval()).swap.confirmed
    assert engine.execute().status == "awaiting_new_disk"
    assert engine.record.step == 8


def complete(engine, *, clear=False):
    to_new(engine)
    engine.confirm_new(NEW, approval(), clear=clear)
    assert engine.execute().status == "awaiting_exit"
    assert not called(engine, EXIT)
    assert engine.exit_maintenance(approval()).status == "completed"
    return engine.record


@pytest.mark.parametrize("scenario,mode", [("S-01", FULL), ("S-04", FULL)])
def test_supported_forward_flow(tmp_path, scenario, mode):
    engine = start(tmp_path, scenario, mode)
    to_new(engine)
    assert len(called(engine, ENTER)) == 1
    assert called(engine, REMOVE)[0]["operation"]["parameters"]["maintenanceSpec"]["vsanMode"]["objectAction"] == REMOVE_ACTION
    if scenario == "S-04":
        assert not called(engine, LED_ON)
        assert engine.record.plan.path_kind == "坏盘更换"
        assert any(row.code == "DD-07" and row.grade == "pass" for row in engine.record.plan.required_findings())
    engine.confirm_new(NEW, approval(), locate=True)
    assert engine.execute().status == "awaiting_exit"
    assert engine.record.last_read.host(HOST).maintenance is True
    assert not called(engine, EXIT)
    if scenario == "S-01":
        before = engine.record.plan.baseline
        maintained = engine.record.steps["execute:3"].after
        assert maintained.capacity_total == before.capacity_total - 1600 * GIB
        assert maintained.capacity_free == before.capacity_free - 1600 * GIB
        assert engine.record.last_read.capacity_total == maintained.capacity_total
    out = engine.exit_maintenance(approval())
    assert out.status == "completed" and out.acceptance["已退出维护"]
    if scenario == "S-01":
        assert out.last_read.capacity_total == out.plan.baseline.capacity_total
        assert out.last_read.capacity_free == out.plan.baseline.capacity_free
    assert len(called(engine, HEALTH)) == 1 and len(called(engine, ADD)) == 1
    assert all(out.done(step) for step in range(1, 14))
    assert out.plan.migration == mode and out.plan.migration_approval.name_source == "取自设置"
    assert engine.repo.load_run(out.id).acceptance == out.acceptance
    assert all(row["status"] == "verified" for row in out.calls)


def test_s03_only_accessibility_selectable(tmp_path):
    s = fixture("S-03")
    assert migration_check(s, s.host(HOST), FULL).grade == "block"
    assert "FTT=1" in migration_check(s, s.host(HOST), FULL).current
    assert not s.host(HOST).estimates[FULL].feasible
    engine = start(tmp_path, "S-03", ACCESS)
    assert engine.execute().status == "awaiting_remove_review"
    assert not called(engine, REMOVE)


@pytest.mark.parametrize("scenario,code,value", [
    ("S-05", "DD-07", "演练对象 D"), ("S-09", "DC-07", "62.0 GiB"),
    ("S-10", "DD-01", "缓存盘"), ("S-10-last", "DD-02", "最后一块"),
    ("S-10-dedup", "DD-03", "去重压缩"), ("S-10-esa", "DC-01", "暂不支持 ESA"),
    ("S-10-stretched", "DC-03", "延伸"), ("S-10-two-node", "DC-03", "双节点"),
    ("S-11", "DC-02", "VxRail Manager"),
])
def test_precheck_blocks_before_first_write(tmp_path, scenario, code, value):
    engine = start(tmp_path, scenario)
    result = engine.execute()
    assert result.status == "blocked" and result.step == 1
    assert code in result.message and value in result.message
    assert result.calls == [] and not engine.backend.state.receipts
    if scenario == "S-11":
        assert engine.backend.state.snapshot.sync.idle and engine.backend.state.snapshot.health


def test_s06_partitions_require_current_specific_approval(tmp_path):
    engine = start(tmp_path, "S-06")
    to_new(engine)
    engine.confirm_new(NEW, approval())
    assert engine.execute().status == "awaiting_new_disk"
    assert "DN-05" in engine.record.message
    assert not called(engine, CLEAR) and not called(engine, ADD)
    engine.confirm_new(NEW, approval(), clear=True)
    assert engine.execute().status == "awaiting_exit"
    assert len(called(engine, CLEAR)) == len(called(engine, ADD)) == 1
    assert called(engine, CLEAR)[0]["operation"]["parameters"]["spec"] == {"partition": []}
    assert engine.exit_maintenance(approval()).status == "completed"


def test_partition_change_after_display_requires_another_confirmation(tmp_path):
    engine = start(tmp_path, "S-06")
    to_new(engine)
    reviewed = engine.progress()["candidates"][0]["reviewed"]
    before = engine.record.last_read.host(HOST).disk(NEW).partitions[0].end_sector
    engine.backend.state.snapshot.host(HOST).disk(NEW).partitions[0].end_sector = before + 4096
    engine.backend.save()
    state = engine.confirm_new(NEW, approval(), clear=True, reviewed=reviewed)
    assert state.status == "awaiting_new_disk" and not state.new_risks
    assert "分区已变化" in state.message and not called(engine, CLEAR)
    assert engine.record.last_read.host(HOST).disk(NEW).partitions[0].end_sector == before + 4096


def test_s07_invalid_replacement_blocks_add(tmp_path):
    engine = start(tmp_path, "S-07")
    to_new(engine)
    engine.confirm_new(NEW, approval())
    state = engine.execute()
    assert state.status == "blocked" and "DN-03" in state.message
    assert not called(engine, ADD)


@pytest.mark.parametrize("scenario", ["S-08", "S-08-foreign"])
def test_s08_never_selects_first_or_foreign_disk(tmp_path, scenario):
    engine = start(tmp_path, scenario)
    to_new(engine)
    assert not engine.record.new_disk and not called(engine, ADD)
    if scenario == "S-08":
        assert "2 块候选" in engine.record.message
        engine.confirm_new("naa.sim-extra", approval())
        assert engine.execute().status == "awaiting_exit"
        assert engine.record.new_disk.name == "naa.sim-extra"
    else:
        assert "另一台主机" in engine.record.message
        assert engine.confirm_new(NEW, approval()).status == "blocked"
        assert not called(engine, ADD)


def test_s12_killed_process_resumes_same_enter_task(tmp_path):
    root = Path(__file__).resolve().parents[2]
    data = tmp_path / "run"
    plan = tmp_path / "plan.json"
    write_json(plan, approved_plan("S-12").model_dump(mode="json"))
    guard = """
import socket, sys
def deny(*args, **kwargs): raise SystemExit(90)
def audit(event, args):
    if event in {'socket.connect', 'socket.bind', 'socket.getaddrinfo', 'socket.gethostbyname'}: deny()
sys.addaudithook(audit)
socket.socket.listen = deny
from vstacklens.disk_maintenance.executor.cli import main
sys.exit(main(sys.argv[1:]))
"""
    env = dict(os.environ, PYTHONPATH=str(root / "src"), PYTHONDONTWRITEBYTECODE="1")
    command = [sys.executable, "-B", "-X", "utf8", "-c", guard, "--data-dir", str(data),
               "execute", "--plan", str(plan), "--poll-seconds", ".08"]
    with (tmp_path / "process.log").open("w", encoding="utf-8") as out:
        process = subprocess.Popen(command, cwd=root, env=env, stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 12
            record_id = None
            while time.monotonic() < deadline:
                paths = list((data / "simulations").glob("*.json"))
                if paths:
                    state = json.loads(paths[0].read_text(encoding="utf8"))
                    task = state["active_task"]
                    if task and 0 < task["remaining"] < task["total"]:
                        record_id = state["record_id"]
                        break
                time.sleep(.03)
            assert record_id is not None and process.poll() is None
            assert not Repository(data).load_run(record_id).done(3)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
    assert process.returncode != 0
    assert cli(["--data-dir", str(data), "execute", "--record", record_id, "--continue",
                "--stop-after", "3", "--poll-seconds", "0"]) == 0
    engine = Engine.load(Repository(data), record_id)
    assert engine.record.done(3) and len(called(engine, ENTER)) == 1
    assert engine.backend.state.active_task is None


@pytest.mark.parametrize("stage", [3, 5])
def test_s13_undo_before_physical_swap_requires_separate_exit(tmp_path, stage):
    engine = start(tmp_path, "S-13")
    assert engine.execute(stop_after=stage).status == "requested_stop"
    assert engine.undo(approval()).status == "awaiting_exit"
    assert len(called(engine, ADD)) == int(stage == 5)
    assert not called(engine, EXIT)
    engine = Engine.load(engine.repo, engine.record.id)
    with pytest.raises(ValueError, match="只能继续撤销"):
        engine.execute()
    assert engine.exit_maintenance(approval()).status == "rolled_back"
    mg = engine.record.last_read.host(HOST).groups[0]
    assert set(mg.members) == set(engine.record.plan.baseline.host(HOST).groups[0].members)
    assert len(called(engine, EXIT)) == 1


def test_s14_undo_denied_after_swap(tmp_path):
    engine = start(tmp_path, "S-14")
    to_new(engine)
    before = deepcopy(engine.record.calls)
    assert "只能继续往前" in engine.undo_summary()
    assert engine.undo(approval()).status == "blocked"
    assert engine.record.phase == "execute" and engine.record.calls == before


def test_s15_manual_maintenance_exit_blocks_next_write(tmp_path):
    engine = start(tmp_path, "S-15")
    assert engine.execute().status == "blocked"
    assert "退出维护模式" in engine.record.message
    assert len(called(engine, ENTER)) == 1 and not called(engine, LED_ON)


@pytest.mark.parametrize("scenario,expected,count", [
    ("S-16", "awaiting_swap", 1), ("S-16-twice", "read_failed", 2)
])
def test_s16_retry_timeout_once(tmp_path, scenario, expected, count):
    engine = start(tmp_path, scenario)
    assert engine.execute().status == expected
    errors = [row for row in engine.record.events if row["event"] == "读取异常"]
    assert len(errors) == count and all(row["step"] == 4 for row in errors)
    if count == 2:
        assert engine.record.message == "读取失败，请重新核查" and not called(engine, LED_ON)
        assert engine.progress()["sync"] is None and engine.progress()["candidates"] is None


def test_s17_space_drift_reconfirmation_does_not_release_infeasible_choice(tmp_path):
    engine = start(tmp_path, "S-17")
    assert engine.execute().status == "reconfirm"
    assert not called(engine, LED_ON) and not engine.record.last_read.host(HOST).estimates[FULL].feasible
    assert engine.reconfirm(approval()).status == "reconfirm"
    assert not engine.record.conditions_approval.confirmed


def test_new_locator_unavailability_cannot_manufacture_manual_confirmation(tmp_path):
    engine = start(tmp_path, "S-01")
    assert engine.execute(stop_after=3).status == "requested_stop"
    engine.backend.state.snapshot.host(HOST).disk(OLD).locator_supported = False
    engine.backend.save()
    state = engine.execute()
    assert state.status == "reconfirm" and not state.done(4)
    assert not called(engine, LED_ON) and not called(engine, REMOVE)
    assert engine.reconfirm(approval()).status == "paused"
    assert engine.execute().status == "awaiting_swap" and not called(engine, LED_ON)


def test_health_receipt_prevents_repeating_retest_after_lost_journal_update(tmp_path, monkeypatch):
    engine = start(tmp_path, "S-01")
    to_new(engine)
    engine.confirm_new(NEW, approval())
    assert engine.execute(stop_after=9).status == "requested_stop"
    original = engine.repo.save_run
    def interrupt(record):
        if any(r["operation"]["method"] == HEALTH and r["status"] == "sent" for r in record.calls):
            raise SystemExit("构造中断：模拟回执已保存，记录还未写入 sent")
        return original(record)
    with monkeypatch.context() as patch:
        patch.setattr(engine.repo, "save_run", interrupt)
        with pytest.raises(SystemExit):
            engine.execute()
    engine = Engine.load(engine.repo, engine.record.id)
    assert called(engine, HEALTH)[0]["status"] == "reserved"
    assert engine.backend.state.health_retests == 1
    assert engine.execute().status == "awaiting_exit"
    assert len(called(engine, HEALTH)) == engine.backend.state.health_retests == 1


def test_s19_elapsed_repair_warning_remains_visible_at_removal_review(tmp_path):
    engine = start(tmp_path, "S-19", ACCESS)
    assert engine.execute().status == "awaiting_remove_review"
    assert engine.progress()["repair"]["remaining_seconds"] > 0
    engine.backend.state.simulated_seconds += 61 * 60
    engine.backend.save()
    assert engine.progress()["repair"]["remaining_seconds"] == 0
    assert engine.progress()["repair"]["rebuild_possible"] is True
    assert not called(engine, REMOVE)


@pytest.mark.parametrize("kind", ["host", "disk", "parameter", "method", "step", "registry"])
def test_s20_gate_refuses_scope_and_approval_mismatch(tmp_path, kind):
    engine = start(tmp_path, "S-20")
    assert engine.execute(stop_after=4).status == "requested_stop"
    run = engine.record
    run.status, run.step = "running", 5
    op = operation(run, REMOVE, side="old")
    registry = [(ADDRESS, INSTANCE)]
    if kind == "host":
        op.target["host_id"] = "other-host"
    elif kind == "disk":
        op.target["disk"]["name"] = "other-disk"
    elif kind == "parameter":
        op.parameters["maintenanceSpec"]["vsanMode"]["objectAction"] = FULL
    elif kind == "method":
        op.method = "HostVsanSystem.RemoveDiskMapping_Task"
    elif kind == "step":
        op.step = 6
    else:
        registry = [(ADDRESS, "another-uuid")]
    before = digest(engine.backend.state.snapshot)
    run.calls.append({"key": op.key, "status": "reserved", "operation": op.model_dump(mode="json")})
    with pytest.raises(PermissionError):
        engine.backend.apply(op, run, registry)
    assert digest(engine.backend.state.snapshot) == before
    assert not called(engine, HEALTH) and engine.backend.state.rejections[-1]["method"] == op.method
    assert not any(REMOVE in key for key in engine.backend.state.receipts)


def test_preparation_and_mode_have_no_default_and_live_execution_absent(tmp_path):
    snapshot = fixture("S-01")
    plan = create_plan(snapshot, host_id=HOST, disk_name=OLD, scenario="S-01")
    assert plan.migration is None and not any(v.confirmed for v in plan.preparation.values())
    e = Engine.start(Repository(tmp_path), plan)
    assert e.execute().status == "blocked" and not e.record.calls
    snapshot.origin = "live"
    with pytest.raises(PermissionError):
        Engine.start(Repository(tmp_path), create_plan(snapshot))


def test_cli_bom_plan_fallback_and_distinct_exit(tmp_path, capsys):
    path = tmp_path / "plan.json"
    data = tmp_path / "data"
    assert cli(["\ufeffplan", "--offline", "S-01", "--host", HOST, "--disk", OLD, "--output", str(path)]) == 0
    assert json.loads(path.read_text(encoding="utf8"))["migration"] is None
    repo = Repository(data)
    repo.save_settings("设置操作人", [])
    path.write_text(approved_plan("S-01").model_dump_json(), encoding="utf-8-sig")
    assert cli(["--data-dir", str(data), "execute", "--plan", str(path), "--stop-after", "5", "--poll-seconds", "0"]) == 0
    msg = capsys.readouterr().out
    assert "设置操作人（取自设置）" in msg
    rid = next((data / "records").glob("*.json")).stem
    assert cli(["--data-dir", str(data), "execute", "--record", rid, "--continue", "--swap", "--poll-seconds", "0"]) == 1
    assert cli(["--data-dir", str(data), "execute", "--record", rid, "--continue", "--new-disk", NEW, "--poll-seconds", "0"]) == 1
    assert repo.load_run(rid).status == "awaiting_exit"
    assert cli(["--data-dir", str(data), "exit-maintenance", "--record", rid, "--yes"]) == 0
    assert repo.load_run(rid).status == "completed"
