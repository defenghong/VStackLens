from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from test_live_backend import FakeWorld
from vstacklens.vsan_expansion.executor.engine import ExecutionEngine
from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.store import Repository


def restore(w, report):
    backend = LiveBackend(w.backend.credentials, w.backend.read(), report["plan"], w.registry, new_password="ESXI-SECRET", handles=w.handles,
                          reader=NS(final_pings=w.pings), refresh=w.refresh, clock=w.clock, sleep=w.clock.sleep, poll_interval=1)
    original = backend._invoke
    def dispatch(op, *args):
        w.pending = op
        return original(op, *args)
    w.backend = backend
    backend._invoke = dispatch
    return ExecutionEngine.restore(report, backend=backend, allowed_vcenters=w.registry)


@pytest.mark.parametrize("interrupted_midstep", [False, True])
def test_undo_restarts_after_completed_steps_or_unrecorded_applied_step(tmp_path, interrupted_midstep):
    w = FakeWorld("vds")
    w.model.snapshot.origin["mode"] = "live"
    engine = w.engine(stop_after=8)
    engine.run()
    repo = Repository(tmp_path)
    def checkpoint(event):
        repo.save_execution_state("restart", engine.report())
        if not interrupted_midstep and event["action"] == "已执行撤销" and event.get("rollback_step") == 7:
            raise SystemExit("external termination")
    engine.callback = checkpoint
    if interrupted_midstep:
        original = w.backend.undo_step
        def interrupted(*args, **kwargs):
            answer = original(*args, **kwargs)
            if args[2] == 7:
                repo.save_execution_state("restart", engine.report())
                raise SystemExit("SDK returned, no completed journal yet")
            return answer
        w.backend.undo_step = interrupted
    with pytest.raises(SystemExit):
        engine.rollback()
    count = sum(call["method"] == "RemoveVirtualNic" for call in w.calls)
    assert count == 2
    saved = repo.load_execution_state("restart")
    assert saved["undo_journal"]["8"]["status"] == "completed"
    reloaded = restore(w, saved)
    reloaded.rollback()
    assert reloaded.status == "rolled_back", reloaded.error
    assert sum(call["method"] == "RemoveVirtualNic" for call in w.calls) == count
    assert sum(call["method"] == "ReconfigureDvs_Task" for call in w.calls) == 2  # add + remove
    assert all(row["undo_status"] == "已撤销" for row in reloaded.rollback_plan())


def test_legacy_event_migrates_completed_undo_and_readback_skips_already_restored():
    w = FakeWorld("vds")
    w.model.snapshot.origin["mode"] = "live"
    engine = w.engine(stop_after=8)
    engine.run()
    before = engine._baselines[8]
    after = Snapshot.from_dict(engine.steps[7]["after"])
    w.backend.undo_step(before, after, 8, "tester")
    assert w.backend.read().get("new.network") != after.get("new.network")  # old conflict predicate was true
    count = len(w.calls)
    answer = w.backend.undo_step(before, after, 8, "tester")
    assert answer["already_restored"] and len(w.calls) == count
    engine.events.append({"action": "已执行撤销", "rollback_step": 8})
    report = engine.report()
    report.pop("undo_journal")
    again = restore(w, report)
    assert again.undo_journal["8"]["status"] == "completed"


@pytest.mark.parametrize("extra", [False, True])
def test_vmk_creation_order_matches_template_or_reports_actual_allocation(extra):
    w = FakeWorld("vds")
    for s in (w.source, w.model.snapshot):
        for key in s.get("cluster.host_ids"):
            for row in s.get(f"host.{key}.network")["vmks"]:
                if "vsan" in row["roles"]: row["device"] = "vmk1"
                elif "vmotion" in row["roles"]: row["device"] = "vmk2"
        if extra:
            s.get("new.network")["vmks"].append({**deepcopy(s.get("new.network")["vmks"][0]), "device":"vmk1", "ip":"192.0.2.200", "roles":[]})
    w.plan["network"]["vmks"]["vsan"]["device"] = "vmk1"
    w.plan["network"]["vmks"]["vmotion"]["device"] = "vmk2"
    w.model.plan = deepcopy(w.plan)
    w.backend.plan = deepcopy(w.plan)
    w.backend._snapshot = Snapshot.from_dict(w.source.to_dict())
    w.backend.initial = Snapshot.from_dict(w.source.to_dict())
    engine = w.engine()
    engine.run()
    assert engine.status == "waiting_exit", engine.error
    vmks = engine.snapshot.get("new.network")["vmks"]
    vsan = next(v for v in vmks if "vsan" in v["roles"])
    vmotion = next(v for v in vmks if "vmotion" in v["roles"])
    assert vsan["device"] == ("vmk2" if extra else "vmk1")
    assert vmotion["device"] == ("vmk3" if extra else "vmk2")
    assert bool(engine.report()["vmk_device_notes"]) == extra
    if extra: assert "实际 vmk2（现有节点为 vmk1）" in engine.vmk_device_notes()[0] or "实际 vmk2（现有节点为 vmk1）" in engine.vmk_device_notes()[1]


def test_real_undo_labels_and_substeps_are_explicit():
    w = FakeWorld("vds")
    engine = w.engine(stop_after=8)
    engine.run()
    rows = engine.rollback_plan()
    assert all("模拟" not in row["action"] + row["risk"] for row in rows)
    assert "vmk1" in rows[0]["action"] and w.plan["new_host"] in rows[0]["action"]
    engine.rollback()
    assert any(e["step"] == 7 and "撤销第 7 步" in e["substep"] for e in engine.events if e["action"] == "已执行撤销")


def test_requested_stop_has_separate_pause_reason():
    w = FakeWorld()
    engine = w.engine(stop_after=8)
    engine.run()
    assert engine.report()["pause_reason"] == "requested_stop" and engine.report()["paused_after"] == 8
