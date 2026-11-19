from copy import deepcopy

import pytest

from vstacklens.vsan_expansion.executor.cli import make_engine, run_scenario
from vstacklens.vsan_expansion.executor.engine import SimulationEngine
from vstacklens.vsan_expansion.executor.operations import Operation, OperationError, WHITELIST
from vstacklens.vsan_expansion.executor.simulation import state_fingerprint
from vstacklens.vsan_expansion.fixtures import load_scene, example_plan


@pytest.mark.parametrize("mode", ["live", "unknown"])
def test_executor_has_no_real_or_archive_write_mode(mode):
    snapshot = load_scene("standard")
    snapshot.origin["mode"] = mode
    with pytest.raises(PermissionError):
        SimulationEngine(snapshot, example_plan(snapshot))


def test_archive_without_live_backend_only_constructs_simulation():
    snapshot = load_scene("standard")
    snapshot.origin["mode"] = "archive"
    engine = SimulationEngine(snapshot, example_plan(snapshot))
    assert not engine.is_live and engine.report()["mode"] == "simulation"


@pytest.mark.parametrize("name", ["standard", "vds", "management-vds", "shared-vmk", "verify-only", "already-managed", "timeout-added", "network-failure", "final-confirm"])
def test_full_recovery_scenarios_reach_acceptance(name):
    report = run_scenario(name, confirm_all=True, exit_maintenance=True)
    assert report["status"] == "completed", report["error"]
    assert report["current_step"] == 15
    assert report["host_state"]["maintenance"] is False
    assert report["host_state"]["in_cluster"] is True
    assert report["acceptance"]["nodes"] == {"before": 3, "after": 4}
    assert report["acceptance"]["raw_capacity_bytes"]["after"] > report["acceptance"]["raw_capacity_bytes"]["before"]
    assert all(x["method"] in WHITELIST for x in report["log"])
    assert all(x["target"]["host"] == report["baseline"]["reads"]["new.identity"]["value"]["uuid"] for x in report["log"])


def test_maintenance_exit_requires_second_explicit_confirmation():
    engine = make_engine(confirm_all=True)
    engine.run()
    assert engine.status == "waiting_exit"
    assert engine.snapshot.get("new.runtime")["maintenance"] is True
    assert not any(x["step"] == 14 for x in engine.log)
    with pytest.raises(ValueError):
        engine.exit_maintenance(confirm=False)
    engine.exit_maintenance(confirm=True)
    assert engine.status == "completed"
    assert any(event["action"] == "确认点②" for event in engine.events)


def test_cannot_exit_maintenance_before_join_verification():
    engine = make_engine(confirm_all=True)
    with pytest.raises(ValueError):
        engine.exit_maintenance()


def test_shared_vmk_creates_exactly_one_adapter_and_two_tags():
    report = run_scenario("shared-vmk", confirm_all=True, exit_maintenance=True)
    creation = [x for x in report["log"] if x["step"] == 8 and x["method"].endswith("AddVirtualNic")]
    tags = [x["parameters"]["role"] for x in report["log"] if x["step"] == 8 and x["method"].endswith("SelectVnicForNicType")]
    assert len(creation) == 1
    assert set(tags) == {"vsan", "vmotion"}
    assert len(report["plan"]["network"]["vmks"]) == 1


def test_verify_only_zero_writes_and_mismatch_never_starts():
    good = run_scenario("verify-only", confirm_all=True, exit_maintenance=True)
    assert good["status"] == "completed"
    assert not any(x["step"] in (7, 8) for x in good["log"])
    assert any(f["code"].startswith("F-ping") for f in good["final_findings"])
    bad = run_scenario("verify-mismatch", confirm_all=True, exit_maintenance=True)
    assert bad["status"] == "blocked" and not bad["log"]
    assert any(f["grade"] == "block" and "→" in f["current"] for f in bad["final_findings"])


def test_timeout_completed_in_background_is_not_repeated():
    engine = make_engine("timeout-added", confirm_all=True)
    engine.run()
    assert engine.status == "failed" and engine.current_step == 2
    assert engine.snapshot.get("new.ownership")["owner"] == "this"
    engine.retry()
    assert engine.status == "waiting_exit"
    assert sum(x["step"] == 2 for x in engine.log) == 1
    assert engine.steps[1]["status"] == "完成"
    assert "没有重复" in engine.steps[1]["readback"]["note"]


def test_network_substep_failure_preserves_successful_changes_and_retries_only_missing():
    engine = make_engine("network-failure", confirm_all=True)
    engine.run()
    assert engine.status == "failed" and engine.current_step == 7
    assert engine.current_substep.startswith("端口组")
    assert engine.report()["changes"]
    completed = [x["substep"] for x in engine.log if x["step"] == 7 and x["status"] == "completed"]
    engine.retry()
    assert engine.status == "waiting_exit"
    for substep in completed:
        assert sum(x["step"] == 7 and x["substep"] == substep for x in engine.log) == 1


@pytest.mark.parametrize("fault,step", [("mtu", 10), ("diskgroup-failure", 12), ("readback-mismatch", 8), ("host-disconnected", 7), ("step:5", 5), ("disk-changed", 12)])
def test_injected_fault_stops_at_exact_step(fault, step):
    engine = make_engine("standard", fault=fault, confirm_all=True)
    if fault == "step:5":
        engine.plan["base"]["ntp_servers"] = ["192.0.2.222"]
        engine.environment.plan = deepcopy(engine.plan)
    engine.run()
    assert engine.status == "failed"
    assert engine.current_step == step
    assert not any(x["step"] > step for x in engine.log)
    if fault == "mtu":
        ping = next(f for f in engine.final_findings if f.code.startswith("F-ping") and f.grade == "block")
        assert "8972 字节" in ping.current and "3 个包" in ping.current and "小包通过" in ping.current
        assert not engine.report()["host_state"]["in_cluster"]
    if fault == "disk-changed":
        assert not any(x["step"] == 12 for x in engine.log)


def test_final_new_confirmation_gates_join_then_continues_automatically():
    engine = make_engine("final-confirm", confirm_all=True)
    engine.run()
    assert engine.status == "waiting_confirmation" and engine.current_step == 10
    assert not any(x["step"] >= 11 for x in engine.log)
    finding = next(f for f in engine.final_findings if f.code == "C-15")
    engine.confirm_final(finding.code, True, "已核对新增模拟告警")
    assert engine.status == "waiting_exit"
    assert engine.final_confirmations["C-15"]["operator"] == "模拟"


def test_management_migration_waits_for_readback_not_just_click():
    engine = make_engine("management-vds", confirm_all=True)
    engine.run()
    assert engine.status == "waiting_manual" and engine.current_step == 9
    engine.manual_continue()
    assert engine.status == "waiting_manual"
    assert engine.error["raw"] == "ManualVerificationFailed"
    engine.environment.perform_manual("management_migration")
    engine.manual_continue()
    assert engine.status == "waiting_exit"


def test_pause_never_cuts_a_write_and_plan_drift_requires_reconfirmation():
    engine = make_engine(confirm_all=True)
    engine.callback = lambda event: engine.pause_after_current() if event["action"] == "步骤完成" and event["step"] == 2 else None
    engine.run()
    assert engine.status == "paused" and engine.current_step == 3
    engine.plan["base"]["ntp_servers"] = ["192.0.2.200"]
    engine.resume()
    assert engine.status == "waiting_confirmation" and len(engine.log) == 1
    assert engine.error["raw"] == "PlanOrStateChanged"
    engine.reconfirm()
    assert engine.status in ("waiting_exit", "waiting_confirmation")


def test_live_state_drift_is_detected_between_steps():
    engine = make_engine(confirm_all=True)
    engine.callback = lambda event: engine.pause_after_current() if event["action"] == "步骤完成" and event["step"] == 2 else None
    engine.run()
    engine.environment.snapshot.get("cluster.capacity")["used_percent"] = 85
    engine.resume()
    assert engine.status == "waiting_confirmation"
    assert not any(x["step"] >= 3 for x in engine.log)


def test_manual_continue_cannot_claim_disconnected_host_has_been_repaired():
    engine = make_engine(fault="host-disconnected", confirm_all=True)
    engine.run()
    writes = len(engine.log)
    engine.manual_continue()
    assert engine.status == "failed" and engine.error["raw"] == "NewHostUnavailable"
    assert len(engine.log) == writes
    engine.environment.perform_manual("reconnect")
    engine.manual_continue()
    assert engine.status == "waiting_exit"


def test_rollback_before_join_restores_initial_new_host_and_records_reverse_order():
    report = run_scenario("rollback", confirm_all=True)
    assert report["status"] == "rolled_back"
    assert report["host_state"] == {"in_vcenter": False, "maintenance": False, "in_cluster": False, "connection": "connected"}
    undo = [e["rollback_step"] for e in report["events"] if e["action"] == "已执行模拟撤销"]
    assert undo == sorted(undo, reverse=True)
    for key in ("new.network", "new.base", "new.ownership"):
        assert report["snapshot"]["reads"][key]["value"] == report["baseline"]["reads"][key]["value"]


def test_post_join_rollback_is_plan_only_even_if_creation_failed():
    engine = make_engine("diskgroup-failure", confirm_all=True)
    engine.run()
    assert engine.status == "failed" and engine.report()["host_state"]["in_cluster"]
    assert all(not row["executable"] and "先评估" in row["risk"] for row in engine.rollback_plan())
    with pytest.raises(PermissionError):
        engine.rollback(confirm=True)


@pytest.mark.parametrize("method,step,kind,host,id_value", [
    ("UnapprovedOperation", 7, "HostNetworkSystem", "own", "own"),
    ("HostNetworkSystem.UpdateVirtualSwitch", 6, "HostNetworkSystem", "own", "own"),
    ("HostNetworkSystem.UpdateVirtualSwitch", 7, "WrongType", "own", "own"),
    ("HostNetworkSystem.UpdateVirtualSwitch", 7, "HostNetworkSystem", "existing", "existing"),
    ("ClusterComputeResource.MoveInto_Task", 11, "ClusterComputeResource", "own", "other-cluster"),
])
def test_allowlist_rejections_are_logged_and_do_not_mutate_state(method, step, kind, host, id_value):
    engine = make_engine(confirm_all=True)
    env = engine.environment
    before = state_fingerprint(env.read())
    own = env.scope
    target = {"type": kind, "host": own if host == "own" else host, "id": own if id_value == "own" else id_value}
    with pytest.raises(OperationError):
        env.apply(Operation(step, method, target, {}, "越权验证"))
    assert state_fingerprint(env.read()) == before
    assert env.log[-1]["status"] == "rejected"


def test_source_snapshot_is_unchanged_by_all_simulated_operations():
    snapshot = load_scene("standard")
    original = snapshot.to_dict()
    plan = example_plan(snapshot)
    engine = SimulationEngine(snapshot, plan, manual_states={"physical_network": {"status": "manual"}})
    engine.run()
    assert snapshot.to_dict() == original


def test_retest_is_limited_to_one_step13_and_never_available_earlier():
    engine = make_engine(confirm_all=True)
    engine.run()
    assert engine.environment.health_retests == 1
    op = next(x for x in engine.log if x["step"] == 13)
    with pytest.raises(OperationError):
        engine.environment.apply(Operation(13, op["method"], op["target"], {"fetchFromCache": False}, "第二次重测"))
    assert engine.environment.health_retests == 1


@pytest.mark.parametrize("kind", ["management", "management-uplink", "service", "verify-only"])
def test_parameter_scope_guards_reject_management_service_and_verify_only_writes(kind):
    engine = make_engine("verify-only" if kind == "verify-only" else "standard", confirm_all=True)
    env = engine.environment
    if kind == "service":
        method, step, parameters = "HostServiceSystem.StartService", 5, {"service": "TSM-SSH"}
    elif kind == "verify-only":
        key, row = next(iter(engine.plan["network"]["vmks"].items()))
        method, step, parameters = "HostNetworkSystem.AddVirtualNic", 8, {"key": key, "vmk": row}
    else:
        switch = deepcopy(engine.plan["network"]["switches"][0])
        if kind == "management":
            switch["name"] = "vSwitch0"
        else:
            switch["uplinks"] = [{"name": "uplink1", "nic": "vmnic0", "role": "active"}]
        method, step, parameters = "HostNetworkSystem.UpdateVirtualSwitch", 7, {"switch": switch}
    before = state_fingerprint(env.read())
    with pytest.raises(OperationError):
        env.apply(Operation(step, method, engine._target(method), parameters, "参数越权"))
    assert env.log[-1]["status"] == "rejected"
    assert state_fingerprint(env.read()) == before


def test_retry_and_manual_continue_do_not_adopt_unreviewed_external_changes():
    engine = make_engine("timeout-added", confirm_all=True)
    engine.run()
    engine.environment.snapshot.get("cluster.capacity")["used_percent"] = 85
    engine.retry()
    assert engine.status == "waiting_confirmation"
    assert not any(x["step"] >= 3 for x in engine.log)
    engine.environment.snapshot.get("vc.about")["instance_uuid"] = "different-vcenter"
    with pytest.raises(ValueError, match="身份"):
        engine.reconfirm()
    other = make_engine("network-failure", confirm_all=True)
    other.run()
    other.environment.snapshot.get("new.runtime")["lockdown"] = "lockdownNormal"
    other.manual_continue()
    assert other.status == "waiting_confirmation"
    other.reconfirm()
    assert other.status == "blocked"
    assert any(f.code == "H-06" and f.grade == "block" for f in other.final_findings)


def test_step13_fails_real_red_health_and_keeps_host_in_maintenance():
    engine = make_engine(fault="health-red", confirm_all=True)
    engine.run()
    assert engine.status == "failed" and engine.current_step == 13
    assert engine.environment.health_retests == 1
    assert engine.report()["host_state"]["maintenance"] is True
    assert not any(x["step"] == 14 for x in engine.log)


def test_undo_preserves_external_cluster_existing_host_and_unrelated_management_changes():
    engine = make_engine(confirm_all=True)
    engine.callback = lambda event: engine.pause_after_current() if event["action"] == "步骤完成" and event["step"] == 8 else None
    engine.run()
    engine.environment.snapshot.get("cluster.alarms").append({"name": "外部新增告警", "status": "red"})
    engine.environment.snapshot.get("host.host-11.runtime")["maintenance"] = True
    engine.environment.snapshot.get("new.network")["vmks"][0]["external_note"] = "人工核对标记"
    engine.rollback(confirm=True)
    assert engine.status == "rolled_back", engine.error
    assert engine.snapshot.get("cluster.alarms")[-1]["name"] == "外部新增告警"
    assert engine.snapshot.get("host.host-11.runtime")["maintenance"] is True
    assert engine.snapshot.get("new.network")["vmks"][0]["external_note"] == "人工核对标记"


def test_undo_stops_if_user_changed_an_object_created_by_this_run():
    engine = make_engine(confirm_all=True)
    engine.callback = lambda event: engine.pause_after_current() if event["action"] == "步骤完成" and event["step"] == 8 else None
    engine.run()
    engine.environment.snapshot.get("new.network")["vmks"][-1]["ip"] = "198.18.30.200"
    engine.rollback(confirm=True)
    assert engine.status == "failed" and engine.error["raw"] == "UndoConflict"
    assert engine.snapshot.get("new.network")["vmks"][-1]["ip"] == "198.18.30.200"
