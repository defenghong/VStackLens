from copy import deepcopy
import json

import pytest

from vstacklens.vsan_expansion.controller import Controller
from vstacklens.vsan_expansion.fixtures import example_plan, load_scene
from vstacklens.vsan_expansion.model import Snapshot, clean
from vstacklens.vsan_expansion.store.repository import read_json, write_json


def ready(name="standard"):
    c = Controller()
    s = load_scene(name)
    c.load(s, example_plan(s))
    return c


def test_confirmation_survives_same_values_but_not_changed_current_state():
    c = ready("confirmations")
    f = next(f for f in c.findings if f.code == "H-03")
    c.confirm(f.code, True, "已核对版本差异")
    again = Snapshot.from_dict(c.snapshot.to_dict())
    again.reads["new.identity"].read_at = "2026-11-12T12:00:00+00:00"
    c.recheck(again)
    assert c.is_confirmed(next(f for f in c.findings if f.code == "H-03"))
    changed = Snapshot.from_dict(again.to_dict())
    changed.get("new.identity")["build"] = "different-build"
    c.recheck(changed)
    assert "H-03" not in c.confirmations
    assert any(e["event"] == "现状变化，确认作废" for e in c.history()[0]["events"])


def test_blocked_checks_cannot_be_confirmed_and_unknown_can():
    c = ready("read-failure")
    assert c.read_failure and not c.findings and not c.drift
    with pytest.raises(ValueError):
        c.confirm("C-11", True)

    c = ready("resync-objects")
    c.snapshot.put("cluster.vlcm", {"enabled": None}, "成功读回但无适用值")
    c.evaluate()
    with pytest.raises(ValueError):
        c.confirm("C-06", True)
    c.confirm("C-11", True, "已人工核对映像管理")
    assert c.is_confirmed(next(f for f in c.findings if f.code == "C-11"))
    c.confirm("C-11", False)
    assert "C-11" not in c.confirmations


def test_plan_reopen_requires_new_read_and_retains_all_history(tmp_path):
    c = ready("confirmations")
    c.confirm("C-03", True, "维护窗口已核对")
    saved = c.save(tmp_path / "plan.json")
    other = Controller()
    other.open_plan(saved)
    assert other.needs_refresh
    assert other.snapshot.origin["mode"] == "archive"
    assert other.confirmations["C-03"]["note"] == "维护窗口已核对"
    before = len(other.history()[0]["events"])
    current = Snapshot.from_dict(other.snapshot.to_dict())
    current.get("cluster.capacity")["used_percent"] = 85
    other.recheck(current)
    assert not other.needs_refresh
    assert any(row["source"] == "cluster.capacity" for row in other.drift)
    assert len(other.history()[0]["events"]) > before


def test_refresh_cannot_reuse_a_plan_for_another_environment_or_host():
    c = ready()
    changed = Snapshot.from_dict(c.snapshot.to_dict())
    changed.get("cluster.identity")["id"] = "other-cluster"
    with pytest.raises(ValueError, match="身份"):
        c.recheck(changed)
    changed = Snapshot.from_dict(c.snapshot.to_dict())
    changed.get("new.identity")["uuid"] = "replacement-server"
    with pytest.raises(ValueError, match="身份"):
        c.recheck(changed)


def test_physical_switch_attestation_never_claims_remote_verification():
    c = ready()
    state = c.verify_manual("physical_network")
    assert state["status"] == "manual"
    assert "无法自动核实" in state["label"]
    assert state["operator"]
    c.plan["network"]["vmks"]["vsan"]["vlan"] = 39
    c.evaluate()
    assert "physical_network" not in c.manual_states


def test_disk_cleanup_is_not_verified_until_new_evidence():
    c = ready("version-disks")
    device = c.snapshot.get("new.disks")[0]["id"]
    c.plan["cleanup_disk_ids"] = [device]
    c.evaluate()
    assert c.verify_manual("clean/" + device)["status"] == "pending"
    current = Snapshot.from_dict(c.snapshot.to_dict())
    current.get("new.disks")[0].update(eligible=True, partitions=False)
    c.recheck(current)
    assert c.verify_manual("clean/" + device)["status"] == "verified"


def test_manual_disk_evidence_unknown_or_later_changed_invalidates_verification():
    c = ready("version-disks")
    device = c.snapshot.get("new.disks")[0]["id"]
    c.plan["cleanup_disk_ids"] = [device]
    assert c.verify_manual("clean/" + device)["status"] == "pending"
    c.snapshot.get("new.disks")[0].update(eligible=True, partitions=False)
    assert c.verify_manual("clean/" + device)["status"] == "verified"
    c.snapshot.get("new.disks")[0]["partitions"] = None
    c.evaluate()
    assert "clean/" + device not in c.manual_states
    assert c.verify_manual("clean/" + device)["status"] == "pending"


def test_initial_baseline_survives_rechecks_and_plan_save(tmp_path):
    c = ready()
    original = c.baseline.get("cluster.capacity")["total_bytes"]
    current = Snapshot.from_dict(c.snapshot.to_dict())
    current.get("cluster.capacity")["total_bytes"] += 123456
    c.recheck(current)
    path = c.save(tmp_path / "baseline.json")
    other = Controller()
    other.open_plan(path)
    assert other.baseline.get("cluster.capacity")["total_bytes"] == original
    assert other.snapshot.get("cluster.capacity")["total_bytes"] == original + 123456


def test_missing_identity_on_refresh_or_acceptance_is_not_equal_evidence():
    c = ready()
    current = Snapshot.from_dict(c.snapshot.to_dict())
    current.get("vc.about")["instance_uuid"] = None
    with pytest.raises(ValueError, match="身份"):
        c.recheck(current)
    assert c.needs_refresh
    with pytest.raises(ValueError, match="身份"):
        c.acceptance(current, c.baseline)


def test_independent_acceptance_skips_unmatched_implicit_baseline():
    c = ready()
    current = Snapshot.from_dict(c.snapshot.to_dict())
    current.get("cluster.identity")["id"] = "another-cluster"
    assert c.acceptance(current)["before_after"] == {}


def test_acceptance_finds_new_host_maintenance_from_cluster_inventory():
    c = ready()
    current = Snapshot.from_dict(c.snapshot.to_dict())
    uuid = current.get("new.identity")["uuid"]
    current.get("host.host-13.identity")["uuid"] = uuid
    current.get("host.host-13.runtime")["maintenance"] = True
    current.reads.pop("new.identity")
    current.reads.pop("new.runtime")
    assert c.acceptance(current)["summary"]["new_host_maintenance"] is True


def test_resolved_blocker_remains_visible_for_readback_verification():
    c = ready("confirmations")
    c.snapshot.get("new.runtime")["lockdown"] = "lockdownNormal"
    c.evaluate()
    assert any(m["id"] == "resolve/H-06" for m in c.manuals())
    current = Snapshot.from_dict(c.snapshot.to_dict())
    current.get("new.runtime")["lockdown"] = "lockdownDisabled"
    c.recheck(current)
    assert c.verify_manual("resolve/H-06")["status"] == "verified"


def test_archive_serialization_drops_secret_fields_and_fault_passwords(tmp_path):
    s = load_scene("standard")
    s.origin.update(password="abc", root_password="def", cookie="sensitive")
    s.failed("example", ["example"], clean("InvalidLogin password=abc", ("abc",)))
    c = Controller()
    c.load(s)
    file = c.save(tmp_path / "safe.json")
    text = file.read_text(encoding="utf-8")
    assert '"password"' not in text
    assert "sensitive" not in text
    assert "root_password" not in text
    assert "password=abc" not in text


def test_record_ids_cannot_escape_isolated_data_directory():
    c = ready()
    c.plan["id"] = "../../other"
    with pytest.raises(ValueError):
        c.save()


def test_acceptance_uses_identity_matched_baseline_and_raw_not_business_capacity():
    c = ready()
    after = Snapshot.from_dict(c.snapshot.to_dict())
    after.get("cluster.host_ids").append("host-14")
    after.get("cluster.capacity")["total_bytes"] += 1024**4
    result = c.acceptance(after)
    assert result["before_after"]["nodes"] == {"before": 3, "after": 4}
    assert result["before_after"]["raw_capacity_bytes"]["after"] > result["before_after"]["raw_capacity_bytes"]["before"]
    mismatch = Snapshot.from_dict(c.snapshot.to_dict())
    mismatch.get("vc.about")["instance_uuid"] = "other-vcenter"
    with pytest.raises(ValueError, match="身份"):
        c.acceptance(after, mismatch)


def test_first_batch_plan_contains_no_executable_attribute():
    c = ready()
    for row in c.steps():
        assert isinstance(row["write_methods"], list)
        assert all(isinstance(name, str) for name in row["write_methods"])
        assert not any(callable(v) for v in row.values())
    exit_step = next(r for r in c.steps() if r["number"] == 14)
    assert "②" in exit_step["checkpoint"]


def test_batch_two_records_deduplicate_snapshots_and_keep_leaf_differences():
    c = ready()
    first_id = c.history()[0]["events"][0]["data"]["snapshot"]["snapshot_id"]
    same = Snapshot.from_dict(c.snapshot.to_dict())
    c.recheck(same)
    assert c.history()[0]["events"][-1]["data"]["snapshot"] == {"snapshot_id": first_id}
    assert len(list((c.repository.root / "snapshots").glob("*.json"))) == 1
    changed = Snapshot.from_dict(same.to_dict())
    changed.get("cluster.capacity")["used_percent"] = 86
    c.recheck(changed)
    assert len(list((c.repository.root / "snapshots").glob("*.json"))) == 2
    difference = next(row for row in c.drift if row["source"] == "cluster.capacity")
    assert difference["changes"] == [{"path": "value.used_percent", "before": 35.56, "after": 86}]
    assert c.repository.load_snapshot(first_id).get("cluster.capacity")["used_percent"] == 35.56


def test_old_inline_record_and_new_snapshot_reference_are_both_readable():
    c = ready()
    value = c.snapshot.to_dict()
    snapshot_id = c.repository.put_snapshot(value)
    assert c.repository.snapshot_value(value).to_dict() == value
    assert c.repository.snapshot_value({"snapshot_id": snapshot_id}).to_dict() == value
    with pytest.raises(ValueError):
        c.repository.load_snapshot("../outside")


def test_execution_snapshot_references_and_incremental_log():
    c = ready()
    snapshot = c.snapshot.to_dict()
    report = {"mode": "simulation", "simulation": True, "snapshot": snapshot, "baseline": snapshot,
              "steps": [{"number": 2, "before": snapshot, "after": snapshot}], "log": [{"at": "first"}], "events": [{"event": "begin"}]}
    c.record_execution(report)
    c.record_execution(report)
    events = [e["data"] for e in c.history()[0]["events"] if e["event"] == "模拟执行"]
    assert events[0]["snapshot"]["snapshot_id"] == events[0]["steps"][0]["before"]["snapshot_id"]
    assert events[1]["log"] == []
    assert events[1]["steps"] == []
    with pytest.raises(ValueError):
        c.record_execution({"mode": "live"})


def test_operator_and_timeout_settings_do_not_overwrite_each_other():
    c = ready()
    assert c.repository.read_timeout == 15
    c.repository.save_read_timeout(45)
    c.repository.save_operator("验收工程师")
    assert c.repository.read_timeout == 45
    assert c.repository.operator == "验收工程师"


def test_real_insurance_requires_both_normalized_address_and_exact_instance():
    from vstacklens.vsan_expansion.executor.insurance import allowed
    c = ready()
    assert c.repository.allowed_vcenters == []
    assert not allowed(c.snapshot, c.repository.allowed_vcenters)
    c.repository.save_allowed_vcenters([{"address": "https://VC.EXAMPLE.TEST:443/", "instance_uuid": "synthetic-vcenter"}])
    assert c.repository.allowed_vcenters == [{"address": "vc.example.test", "instance_uuid": "synthetic-vcenter"}]
    assert allowed(c.snapshot, c.repository.allowed_vcenters)
    changed = Snapshot.from_dict(c.snapshot.to_dict())
    changed.get("vc.about")["instance_uuid"] = "replacement-server"
    assert not allowed(changed, c.repository.allowed_vcenters)
    c.repository.save_task_timeouts({"disk_group": 2400})
    assert c.repository.task_timeouts["disk_group"] == 2400
    assert c.repository.allowed_vcenters


def test_real_execution_resume_state_is_complete_and_credential_free():
    c = ready()
    snapshot = c.snapshot.to_dict()
    report = {"mode": "live", "simulation": False, "snapshot": snapshot, "baseline": snapshot,
              "created": {"vmks": ["vmk1", "vmk2"]}, "plan": c.plan, "password": "do-not-store", "log": [], "events": [], "steps": []}
    c.record_execution(report)
    raw = c.repository.load_execution_state(c.record_id, resolve_snapshots=False)
    assert "snapshot_id" in raw["snapshot"]
    restored = c.repository.load_execution_state(c.record_id)
    assert restored["snapshot"] == snapshot
    assert restored["created"] == {"vmks": ["vmk1", "vmk2"]}
    assert "password" not in restored
    assert c.history()[0]["events"][-1]["event"] == "真实执行"
