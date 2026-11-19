"""Interrupted undo CLI recovery, durable progress and one-way execution lock."""
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from test_live_backend import FakeWorld
from test_live_repair1 import restore
from vstacklens.vsan_expansion.__main__ import main
from vstacklens.vsan_expansion.executor import commands
from vstacklens.vsan_expansion.executor.recovery import INTERRUPTED, restored_journal, undo_step_status
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.store import Repository


def prepared():
    w = FakeWorld("vds")
    for s in (w.source,w.model.snapshot):
        s.get("new.ownership").update(owner="this",location="standalone",inventory_host_id="host-live-new")
    w.model.snapshot.origin["mode"] = "live"
    w.backend._snapshot = Snapshot.from_dict(w.source.to_dict())
    w.backend.initial = Snapshot.from_dict(w.source.to_dict())
    e = w.engine(stop_after=8)
    e.run()
    assert e.status == "paused"
    assert [(r["step"],r["undo_status"]) for r in e.rollback_plan()] == [(8,"待撤销"),(7,"待撤销"),(3,"待撤销")]
    return w,e


def cli(w,repo,monkeypatch,*,interrupt7=False):
    class Reader:
        def __init__(self,*args,**kwargs): pass
        def read(self,*args): return w.model.read()
        def final_pings(self,*args): return w.pings(*args)
    def backend_factory(credentials,snapshot,plan,**kwargs):
        from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
        backend = LiveBackend(credentials,snapshot,plan,w.registry,handles=w.handles,new_password="fake",reader=Reader(),
                              refresh=w.refresh,clock=w.clock,sleep=w.clock.sleep)
        w.backend = backend
        original = backend._invoke
        def dispatch(op,*args):
            w.pending = op
            result = original(op,*args)
            if interrupt7 and op.direction == "undo" and op.step == 7:
                raise SystemExit("Killed after step7 SDK write, before completion checkpoint")
            return result
        backend._invoke = dispatch
        return backend
    monkeypatch.setattr(commands,"credentials",lambda *a:(w.backend.credentials,"fake"))
    def run(*,yes=False,list_only=False):
        return commands.real_command(NS(command="undo",plan=None,record="repair4",yes=yes,list=list_only),repository=repo,
                                     reader_factory=Reader,backend_factory=backend_factory)
    return run


@pytest.mark.parametrize("interruption", ["after8","during7"])
def test_cli_lists_durable_progress_and_resumes_without_duplicate_writes(tmp_path,monkeypatch,capsys,interruption):
    w,e = prepared()
    repo = Repository(tmp_path)
    repo.save_allowed_vcenters(w.registry)
    repo.save_execution_state("repair4",e.report())
    run = cli(w,repo,monkeypatch,interrupt7=interruption=="during7")
    original_print = commands._show_progress
    def printed(event):
        if event["action"] == "已执行撤销" and event.get("rollback_step") == 8:
            assert repo.load_execution_state("repair4")["undo_journal"]["8"]["status"] == "completed"
            original_print(event)
            if interruption == "after8": raise SystemExit("Killed after durable completion was printed")
        else: original_print(event)
    monkeypatch.setattr(commands,"_show_progress",printed)
    with pytest.raises(SystemExit): run(yes=True)
    saved = repo.load_execution_state("repair4")
    assert saved["undo_journal"]["8"]["status"] == "completed"
    if interruption == "during7": assert saved["undo_journal"]["7"]["status"] == "running"
    assert saved["pause_reason"] is None
    before = len(w.calls)
    capsys.readouterr()
    assert run(list_only=True) == 0
    output = capsys.readouterr().out
    assert "[已撤销] 撤销第 8 步" in output
    assert (f"[{INTERRUPTED}] 撤销第 7 步" in output) == (interruption=="during7")
    assert "[待撤销] 撤销第 3 步" in output
    assert "结果：撤销中途中断" in output and "已撤步骤：8" in output and "还剩步骤：7、3" in output
    assert "undo --record repair4 --yes 续撤" in output
    assert "已按要求" not in output and "execute --record" not in output
    assert len(w.calls) == before
    run = cli(w,repo,monkeypatch)  # A fresh process has no interruption injection.
    monkeypatch.setattr(commands,"_show_progress",original_print)
    assert run(yes=True) == 0
    result = repo.load_execution_state("repair4")
    assert result["status"] == "rolled_back"
    assert sum(c["method"] == "RemoveVirtualNic" for c in w.calls) == 2
    assert sum(c["method"] == "ReconfigureDvs_Task" for c in w.calls) == 2  # add + remove
    assert all(r["undo_status"] == "已撤销" for r in result["rollback"])


@pytest.mark.parametrize("flavor", ["phase","journal_only","rolled_back"])
def test_cli_forward_commands_are_rejected_before_credentials_without_record_changes(tmp_path,monkeypatch,capsys,flavor):
    w,e = prepared()
    report = e.report()
    report["undo_journal"] = {"8":{"status":"running"}} if flavor != "rolled_back" else {}
    report["phase"] = "undo" if flavor == "phase" else "execute"
    if flavor == "rolled_back": report["status"] = "rolled_back"
    repo = Repository(tmp_path)
    repo.save_execution_state("repair4",report)
    monkeypatch.setattr(commands,"Repository",lambda:repo)
    def forbidden(*a,**kw): raise AssertionError("Forward rejection must not request credentials or connect")
    monkeypatch.setattr(commands,"credentials",forbidden)
    state_file = repo.root / "executions/repair4.json"
    original = state_file.read_bytes()
    calls = len(w.calls)
    for args in (["execute","--record","repair4","--continue"],["execute","--record","repair4","--retry"],["exit-maintenance","--record","repair4"]):
        assert main(args) == 1
        assert "只能用 undo --record repair4 --yes 续撤" in capsys.readouterr().err
        assert state_file.read_bytes() == original and len(w.calls) == calls


def test_engine_journal_only_lock_prevents_all_forward_mutations_and_still_allows_undo():
    w,e = prepared()
    e.undo_journal = {"8":{"status":"running"}}
    assert e.phase == "execute"
    before = e.report()
    count = len(w.calls)
    for action,args in (("run",()),("resume",()),("retry",()),("manual_continue",()),("exit_maintenance",()),("reconfirm",()),("recheck_final",()),("confirm_final",("C-04",))):
        with pytest.raises(PermissionError,match="只能用 undo"):
            getattr(e,action)(*args)
        assert e.report() == before and len(w.calls) == count
    e.rollback()
    assert e.status == "rolled_back"
    count = len(w.calls)
    with pytest.raises(PermissionError): e.resume()
    assert e.status == "rolled_back" and len(w.calls) == count


def test_unrecorded_completed_undo_is_interrupted_until_readback_and_legacy_events_migrate(tmp_path):
    w,e = prepared()
    repo = Repository(tmp_path)
    def checkpoint(event): repo.save_execution_state("restart",e.report())
    e.callback = checkpoint
    original = w.backend.undo_step
    def stopped(*args,**kwargs):
        answer = original(*args,**kwargs)
        if args[2] == 8: raise SystemExit("Killed after SDK effect but before completed event")
        return answer
    w.backend.undo_step = stopped
    with pytest.raises(SystemExit): e.rollback()
    saved = repo.load_execution_state("restart")
    assert saved["undo_journal"]["8"]["status"] == "running"
    resumed = restore(w,saved)
    assert resumed.rollback_plan()[0]["undo_status"] == INTERRUPTED
    count = sum(c["method"] == "RemoveVirtualNic" for c in w.calls)
    resumed.rollback()
    assert resumed.status == "rolled_back" and sum(c["method"] == "RemoveVirtualNic" for c in w.calls) == count
    legacy = deepcopy(saved)
    legacy["undo_journal"] = {}
    assert undo_step_status(restored_journal(legacy),8) == INTERRUPTED
    legacy["events"].append({"action":"已执行撤销","rollback_step":8})
    assert undo_step_status(restored_journal(legacy),8) == "已撤销"
