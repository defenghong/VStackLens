"""F-08--F-11 regressions; local archived evidence and FakeSDK only."""
from copy import deepcopy
from functools import lru_cache
import gzip
import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim

from test_live_backend import FakeWorld
from vstacklens.vsan_expansion.checks import cluster_checks
from vstacklens.vsan_expansion.executor.commands import _show_progress, findings_for, requested_stop_hint
from vstacklens.vsan_expansion.executor.engine import ExecutionEngine
from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
from vstacklens.vsan_expansion.executor.operations import OperationError
from vstacklens.vsan_expansion.model import Snapshot, digest
from vstacklens.vsan_expansion.readers.live import Credentials
from vstacklens.vsan_expansion.readers.normalize import derived_health


@lru_cache(maxsize=1)
def recorded_before_creation():
    path = Path(__file__).parent / "fixtures_live_repairs/before-diskgroups-cf978247.json.gz"
    return json.loads(gzip.decompress(path.read_bytes()))


def recovery_at_step12():
    f = deepcopy(recorded_before_creation())
    initial, current = Snapshot.from_dict(f["initial"]), Snapshot.from_dict(f["before12"])
    w = FakeWorld("vds")
    w.source, w.plan = initial, f["plan"]
    w.plan["base"]["hostname"] = "nested-esxi04"  # Valid planned input for this replay.
    w.model.snapshot, w.model.plan = current, deepcopy(w.plan)
    w.model.new_id = current.get("new.ownership")["inventory_host_id"]
    w.host = vim.HostSystem(w.model.new_id, w)
    w.cluster = vim.ClusterComputeResource(w.plan["target"]["id"], w)
    w.handles.update(host=w.host, cluster=w.cluster)
    w.content.about.instanceUuid = initial.get("vc.about")["instance_uuid"]
    w.registry = [{"address":initial.origin["vcenter"], "instance_uuid":initial.get("vc.about")["instance_uuid"]}]
    w.backend = LiveBackend(Credentials(initial.origin["vcenter"], "offline-test", "fake"), current, w.plan, w.registry,
                            handles=w.handles, reader=NS(), refresh=w.refresh, clock=w.clock, sleep=w.clock.sleep)
    confirmations = {row.code: {**f["confirmations"][row.code], "fingerprint":row.fingerprint} for row in findings_for(initial,w.plan) if row.code in f["confirmations"]}
    e = ExecutionEngine(current,w.plan,confirmations=confirmations,backend=w.backend,allowed_vcenters=w.registry)
    e.initial = w.backend.initial = initial
    for row, saved in zip(e.steps, f["steps"]): row.update(saved)
    e.steps[10]["after"] = f["after11"]
    e.current_step, e.status, e.error = 12, "waiting_confirmation", {"raw":"PlanOrStateChanged"}
    e._approved_plan = digest(w.plan)
    e._boundary_snapshot = Snapshot.from_dict(f["after11"])
    e._expected_state = e._state_fingerprint(e._boundary_snapshot)
    return w,e


@pytest.mark.parametrize("case,grade,unavailable", [
    ("new_empty","pass",False), ("old_empty","confirm",True),
    ("old_yellow","block",False), ("old_red","block",False),
    ("missing_status","confirm",True), ("unknown_status","confirm",True),
    ("wrong_name","confirm",True), ("disks_none","confirm",True),
    ("host_error","confirm",True), ("after12","confirm",True),
])
def test_real_record_disk_health_exception_is_exactly_pre_creation(case,grade,unavailable):
    w,e = recovery_at_step12()
    raw = w.model.snapshot.get("cluster.cached_health_raw")
    new = next(h for h in raw["physicalDisksHealth"] if h["hostname"] == e.plan["new_host"])
    old = next(h for h in raw["physicalDisksHealth"] if h is not new)
    assert new["disks"] == [] and w.model.snapshot.get("cluster.disks")["issues"] is None
    if case == "old_empty": old["disks"] = []
    elif case in ("old_yellow","old_red"): old["disks"][0]["summaryHealth"] = case.removeprefix("old_")
    elif case == "missing_status": old["disks"][0]["operationalHealth"] = None
    elif case == "unknown_status": old["disks"][0]["operationalHealth"] = "unknown"
    elif case == "wrong_name": new["hostname"] = e.plan["new_host"] + "0"
    elif case == "disks_none": new["disks"] = None
    elif case == "host_error": new["error"] = "QueryFailed"
    elif case == "after12": e.steps[11]["status"] = "完成"
    # Reproduce the normal reader's default result before the stage-aware recheck.
    w.model.snapshot.put("cluster.disks", derived_health(raw)["disks"], "Unmodified preflight policy")
    assert derived_health(raw)["disks"].get("expected_empty_host") is None
    e.reconfirm("offline-test")
    finding = next(f for f in e.final_findings if f.code == "C-08")
    assert (finding.grade,finding.unavailable) == (grade,unavailable), finding.current
    assert not w.calls
    if case == "new_empty":
        assert finding.evidence["cluster.disks"]["value"]["expected_empty_host"] == e.plan["new_host"]
        assert [f.code for f in e._pending(e.final_findings)] == ["C-04"]


@pytest.mark.parametrize("alias", ["name","inventory_id"])
def test_empty_new_host_row_can_match_unique_name_or_inventory_id(alias):
    w,e = recovery_at_step12()
    raw = w.model.snapshot.get("cluster.cached_health_raw")
    row = next(h for h in raw["physicalDisksHealth"] if h["hostname"] == e.plan["new_host"])
    w.model.snapshot.get("new.identity")["name"] = "new-esxi.example.test"
    row["hostname"] = "new-esxi.example.test" if alias == "name" else w.model.new_id
    e.reconfirm("offline-test")
    assert next(f for f in e.final_findings if f.code == "C-08").grade == "pass"


def test_before_join_preflight_still_marks_empty_new_row_unavailable():
    f = recorded_before_creation()
    s = Snapshot.from_dict(f["before12"])
    raw = s.get("cluster.cached_health_raw")
    s.put("cluster.disks",derived_health(raw)["disks"],"Default preflight remains unchanged")
    assert next(f for f in cluster_checks(s) if f.code == "C-08").unavailable


def test_live_step13_output_and_execution_metadata_contain_no_simulation_label(capsys):
    w = FakeWorld()
    e = w.engine(stop_after=13)
    e.callback = _show_progress
    e.run()
    assert e.status == "waiting_exit",e.error
    assert e.current_substep == "健康实时重测"
    report = e.report()
    # Snapshot sources deliberately identify the in-memory fake; assert the
    # user-visible execution/result metadata, rather than rewriting provenance.
    metadata = {key:report[key] for key in ("current_substep","events","log","final_findings")}
    assert "模拟" not in json.dumps(metadata,ensure_ascii=False)
    assert "模拟" not in capsys.readouterr().out
    assert "健康实时重测" in e.steps[12]["writes"][0]["substep"]
    assert w.backend._error(OperationError("TestError","测试异常")).task == "真实操作"
    # The engine's own preconditions also use OperationError's default task.
    other = FakeWorld()
    failed = other.engine()
    failed._expected_state = failed._state_fingerprint(other.source)
    assert not failed._step(4)  # Host has not entered maintenance yet.
    assert failed.error["task"] == "真实核查" and not other.calls


@pytest.mark.parametrize("stage", [8,11,13])
def test_requested_stop_hint_matches_current_recovery_stage(stage):
    result = {"paused_after":stage,"status":"waiting_exit" if stage==13 else "paused","host_state":{"in_cluster":stage>=11}}
    hint = requested_stop_hint(result,"test-record")
    if stage == 8:
        assert "execute --record test-record --continue" in hint and "undo --record test-record --list" in hint
        assert "已入集群" not in hint
    else:
        assert "已入集群，不支持一键撤销" in hint and "undo --record" not in hint
        assert ("exit-maintenance --record test-record" in hint) == (stage==13)
        assert ("--continue" in hint) == (stage==11)


@pytest.mark.parametrize("large,small,error,expected", [
    (True,None,None,"大包通过（小包无需补测）"),
    (False,True,None,"大包不通；小包通过"),
    (False,False,None,"大包不通；小包不通"),
    (None,None,"探测失败","大包未核实／未执行；小包未核实／未执行"),
])
def test_ping_summary_distinguishes_skipped_fallback_and_failed_probe(large,small,error,expected,capsys):
    w = FakeWorld()
    original = w.pings
    def pings(*args):
        rows = original(*args)
        for row in rows:
            row.update(large_ping=large,small_ping=small,large_received=3 if large else 0 if large is False else None,errors=[error] if error else [])
        return rows
    w.backend.reader.final_pings = pings
    e = w.engine(stop_after=10)
    e.callback = _show_progress
    e.run()
    checks = [f for f in e.final_findings if f.code.startswith("F-ping/")]
    assert checks and all(expected in f.current for f in checks)
    assert all((f.grade == "pass") == (large is True) for f in checks)
    assert expected in capsys.readouterr().out
    assert expected in json.dumps(e.report()["final_findings"],ensure_ascii=False)
    if error: assert all(error in f.current for f in checks)
