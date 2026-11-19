"""Offline regression evidence for the 2026-11-14 live forward interruption."""
from copy import deepcopy
from functools import lru_cache
import gzip
import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim

from test_live_backend import FakeWorld
from vstacklens.vsan_expansion.executor.commands import confirm_pending_cli, findings_for, _show_progress
from vstacklens.vsan_expansion.executor.engine import ExecutionEngine
from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
from vstacklens.vsan_expansion.executor.progress_checks import membership_state
from vstacklens.vsan_expansion.model import Snapshot, digest
from vstacklens.vsan_expansion.readers.live import Credentials


@pytest.mark.parametrize("converges", [True, False])
def test_move_waits_for_every_original_peer_and_never_repeats_move(converges):
    w = FakeWorld()
    engine = w.engine(stop_after=11)
    original = w.backend._refresh_hook
    reads = []
    def refresh(step, snapshot):
        result = original(step, snapshot)
        if step == 11 and result.get("new.vsan").get("member"):
            reads.append(1)
            if not converges or len(reads) == 1:
                # New host already joined, but every existing node still sees three.
                for key in w.source.get("cluster.host_ids"):
                    result.get(f"host.{key}.vsan")["status"]["memberUuid"] = deepcopy(w.source.get(f"host.{key}.vsan")["status"]["memberUuid"])
        return result
    w.backend._refresh_hook = refresh
    engine.run()
    assert len(reads) >= 2
    if converges:
        assert engine.status == "paused", engine.error
        assert membership_state(engine.snapshot, engine.initial)["ready"]
    else:
        assert engine.status == "failed" and engine.error["raw"] == "LiveReadbackMismatch"
        engine.retry()
        assert engine.status == "failed"
    assert sum(c["method"] == "MoveInto_Task" for c in w.calls) == 1


@pytest.mark.parametrize("drift", ["foreign", "missing"])
def test_expected_membership_normalization_preserves_other_drift(drift):
    w = FakeWorld()
    engine = w.engine(stop_after=11)
    engine.run()
    before = engine._expected_state
    key = w.source.get("cluster.host_ids")[0]
    members = w.model.snapshot.get(f"host.{key}.vsan")["status"]["memberUuid"]
    if drift == "foreign": members.append("foreign-node-uuid")
    else: members.remove(w.source.get(f"host.{key}.vsan")["status"]["nodeUuid"])
    engine.stop_after = 12
    engine.manual_continue()
    assert engine.status == "waiting_confirmation" and engine.error["raw"] == "PlanOrStateChanged"
    assert engine._state_fingerprint(engine.snapshot) != before
    engine.reconfirm("test")
    assert engine.status == "blocked" and any(f.code == "J-11-membership" for f in engine.final_findings)
    assert not any(c["method"] == "InitializeDiskMappings" for c in w.calls)


@lru_cache(maxsize=1)
def real_evidence():
    return json.loads(gzip.decompress((Path(__file__).parent / "fixtures_live_repairs" / "forward-after11.json.gz").read_bytes()))


def derived_real_engine():
    """Derive after11: copy peer convergence, new yellow and maintenance HA only.

    All other normalized evidence stays at the recorded after11 boundary. The
    source recovery record and its snapshots are never opened or edited here.
    """
    fixture = deepcopy(real_evidence())
    initial = Snapshot.from_dict(fixture["initial"])
    boundary = Snapshot.from_dict(fixture["steps"]["11"]["after"])
    current = Snapshot.from_dict(boundary.to_dict())
    latest = Snapshot.from_dict(fixture["latest"])
    for key in initial.get("cluster.host_ids"):
        current.get(f"host.{key}.vsan")["status"]["memberUuid"] = deepcopy(latest.get(f"host.{key}.vsan")["status"]["memberUuid"])
    for test in latest.get("cluster.health")["tests"]:
        if test.get("status") == "yellow" and "Stats DB object conflicts" in test.get("name", ""):
            health = current.get("cluster.health")
            health["tests"] = [t for t in health["tests"] if t.get("id") != test["id"]] + [deepcopy(test)]
            health["overall"] = "yellow"
    current.put("cluster.ha", {"issues": [f"{fixture['plan']['new_host']}：vSphere HA agent on {fixture['plan']['new_host']} in cluster vSAN in Datacenter is disabled"]}, "Derived maintenance expectation from real record")
    w = FakeWorld("vds")
    w.source, w.plan = initial, fixture["plan"]
    # VP-07 now requires a unique planned hostname. Keep the captured archive
    # unchanged and supply the valid new-host input for this test replay.
    w.plan["base"]["hostname"] = "nested-esxi04"
    w.model.snapshot, w.model.plan = current, deepcopy(w.plan)
    w.model.initial = initial
    w.model.new_id = fixture["backend_state"]["new_id"]
    w.host = vim.HostSystem(w.model.new_id, w)
    w.cluster = vim.ClusterComputeResource(w.plan["target"]["id"], w)
    w.handles.update(host=w.host, cluster=w.cluster)
    w.registry = [{"address": initial.origin["vcenter"], "instance_uuid": initial.get("vc.about")["instance_uuid"]}]
    w.content.about.instanceUuid = initial.get("vc.about")["instance_uuid"]
    w.backend = LiveBackend(Credentials(initial.origin["vcenter"], "test", "fake"), current, w.plan, w.registry, handles=w.handles, reader=NS(final_pings=w.pings), refresh=w.refresh, clock=w.clock, sleep=w.clock.sleep)
    original = w.backend._invoke
    def dispatch(op, *args):
        w.pending = op
        return original(op, *args)
    w.backend._invoke = dispatch
    confirmations = {f.code: {**fixture["confirmations"][f.code], "fingerprint": f.fingerprint} for f in findings_for(initial, w.plan) if f.code in fixture["confirmations"]}
    engine = ExecutionEngine(current, w.plan, confirmations=confirmations, backend=w.backend, allowed_vcenters=w.registry)
    engine.initial = w.backend.initial = initial
    for number, row in fixture["steps"].items():
        engine.steps[int(number) - 1].update(row)
        engine._baselines[int(number)] = Snapshot.from_dict(row["before"])
    w.backend.restore_state(fixture["backend_state"])
    engine._approved_plan = digest(w.plan)
    engine._expected_state = engine._state_fingerprint(boundary)
    engine._boundary_snapshot = boundary
    engine.current_step, engine.status, engine.stop_after = 12, "paused", 12
    return w, engine


def test_real_record_only_new_yellow_needs_confirmation_then_disk_creation():
    w, engine = derived_real_engine()
    engine.manual_continue()
    assert engine.status == "waiting_confirmation"
    changes = engine.state_changes()
    assert any("health_risks" in c["path"] for c in changes)
    assert not any("memberUuid" in c["path"] for c in changes)
    engine.reconfirm("test")
    assert engine.status == "waiting_confirmation", (engine.error, [(f.code, f.current) for f in engine._pending(engine.final_findings)])
    pending = engine._pending(engine.final_findings)
    assert [f.code for f in pending] == ["C-04"], [(f.code, f.current) for f in pending]
    assert "Stats DB object conflicts" in pending[0].current
    engine.confirm_final("C-04", operator="test", note="Known snapshot rollback stats issue")
    assert engine.status == "paused" and engine.steps[11]["status"] == "完成", engine.error
    assert [c["method"] for c in w.calls] == ["InitializeDiskMappings"]


@pytest.mark.parametrize("drift", ["cluster", "vsan_uuid", "ip", "old_host", "old_ha", "missing_vmk"])
def test_stage_checks_do_not_exempt_foreign_changes_and_can_recover(drift):
    w, engine = derived_real_engine()
    original = w.model.read()
    if drift == "cluster": w.model.snapshot.get("new.ownership").update(location="other_cluster", cluster_id="wrong-cluster")
    elif drift == "vsan_uuid": w.model.snapshot.get("new.vsan")["uuid"] = "wrong-vsan-uuid"
    elif drift == "ip":
        ip = next(iter(engine.plan["network"]["vmks"].values()))["ip"]
        w.model.snapshot.get("vc.inventory")["vmks"].append({"host_id":"foreign-host", "host":"foreign.example", "ip":ip, "roles":["vsan"]})
    elif drift == "old_host": w.model.snapshot.get(f"host.{engine.initial.get('cluster.host_ids')[0]}.runtime")["connection_state"] = "disconnected"
    elif drift == "missing_vmk": w.model.snapshot.get("new.network")["vmks"] = [v for v in w.model.snapshot.get("new.network")["vmks"] if "vsan" not in v.get("roles", [])]
    else: w.model.snapshot.get("cluster.ha")["issues"].append("10.20.10.10：vSphere HA agent is disabled")
    engine.manual_continue()
    engine.reconfirm("test")
    pending = engine._pending(engine.final_findings)
    if drift == "old_ha":
        assert "C-14" in [f.code for f in pending]
        return
    assert engine.status == "blocked", [(f.code, f.current) for f in pending]
    assert engine.error["raw"] == "StageRecheckBlocked" and engine.error["blockers"]
    assert not w.calls
    w.model.snapshot = original
    engine.reconfirm("test")
    assert engine.status == "waiting_confirmation"
    assert [f.code for f in engine._pending(engine.final_findings)] == ["C-04"]


def test_cli_shows_named_differences_results_and_accepts_bom(monkeypatch, capsys):
    w = FakeWorld()
    engine = w.engine(stop_after=11)
    engine.callback = _show_progress
    engine.run()
    output = capsys.readouterr().out
    assert "收到 3/3 包" in output and "最终检查：阻断 0 项" in output
    key = w.source.get("cluster.host_ids")[0]
    w.model.snapshot.get(f"host.{key}.runtime")["maintenance"] = True
    engine.manual_continue()
    replies = iter([" \ufeff确认 ", "\ufefftest", "\ufeff确认", "test", "checked"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(replies))
    engine.stop_after = 13
    confirm_pending_cli(engine)
    output = capsys.readouterr().out
    assert "变化 host.esxi01.runtime.value.maintenance" in output
    assert "host-11" not in output
    assert "健康复测：" in output
    assert engine.status == "waiting_exit", engine.error


def test_legacy_after11_fingerprint_migrates_without_approving_new_health():
    w, engine = derived_real_engine()
    report = engine.report()
    report.pop("fingerprint_version")
    report.pop("boundary_snapshot")
    report["expected_state_fingerprint"] = "legacy-format"
    report.update(status="blocked", error={"raw":"PlanOrStateChanged"})
    restored = ExecutionEngine.restore(report, backend=w.backend, allowed_vcenters=w.registry)
    assert restored.error["raw"] == "StageRecheckBlocked"
    assert restored._expected_state != restored._state_fingerprint(restored.snapshot)
    restored.reconfirm("test")
    assert [f.code for f in restored._pending(restored.final_findings)] == ["C-04"]


@pytest.mark.parametrize("stage", [3, 7, 8, 12])
def test_reconfirmation_at_each_stage_accepts_only_expected_effects(stage):
    w = FakeWorld("vds")
    engine = w.engine(stop_after=stage)
    engine.run()
    assert engine.status == "paused", engine.error
    w.model.snapshot.get("cluster.health")["tests"].append({"id":"new-yellow", "name":"New unrelated yellow", "status":"yellow"})
    engine.manual_continue()
    assert engine.status == "waiting_confirmation"
    engine.reconfirm("test")
    assert [f.code for f in engine._pending(engine.final_findings)] == ["C-04"], [(f.code, f.current) for f in engine._pending(engine.final_findings)]


def test_original_license_approval_does_not_cover_a_new_license_risk():
    w, engine = derived_real_engine()
    w.model.snapshot.get("cluster.vsan_license")["id"] = "changed-vsan-license"
    engine.manual_continue()
    engine.reconfirm("test")
    assert "C-13" in [f.code for f in engine._pending(engine.final_findings)]


def test_join_consumed_exact_license_capacity_is_not_charged_twice():
    w = FakeWorld()
    for snapshot in (w.source, w.model.snapshot):
        snapshot.get("cluster.vsan_license").update(total=8, used=6, remaining=2)
    w.backend._snapshot = w.source
    w.backend.initial = Snapshot.from_dict(w.source.to_dict())
    engine = w.engine(stop_after=11)
    engine.run()
    assert engine.status == "paused", engine.error
    w.model.snapshot.get("cluster.vsan_license").update(used=8, remaining=0)
    w.model.snapshot.get("cluster.health")["tests"].append({"id":"new-yellow", "name":"Unrelated yellow", "status":"yellow"})
    engine.manual_continue()
    engine.reconfirm("test")
    assert [f.code for f in engine._pending(engine.final_findings)] == ["C-04"]
