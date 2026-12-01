"""Full reads of auxiliary evidence and strict execution readback, offline only."""
from types import SimpleNamespace

import pytest

from test_live_backend import FakeWorld
from test_smoke_fix_20261119 import offline_reader
from vstacklens.vsan_expansion.__main__ import main
from vstacklens.vsan_expansion.executor import commands
from vstacklens.vsan_expansion.executor.fingerprints import configuration_changes, configuration_fingerprint, matches_configuration
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.read_status import READ_FAILED, ReadFailure, is_critical_read, require_read
from vstacklens.vsan_expansion.readers import certificates, live
from vstacklens.vsan_expansion.store import Repository
from vstacklens.vsan_expansion.store.repository import read_json


def plan_from_fake_reader(tmp_path, monkeypatch, failed_key, failures, *, world=None):
    world = world or FakeWorld()
    calls, waits = [], []
    repository = Repository(tmp_path / "local")
    path = tmp_path / "plan.json"

    def reader_factory(credentials, *, timeout):
        reader = offline_reader(world, calls, disk_failure=failed_key == "new.disks", sleep=waits.append)
        native_accessor = world.InvokeAccessor

        def inventory_accessor(obj, prop):
            if obj == world.cluster and prop.name == "host":
                return world.existing_hosts
            return native_accessor(obj, prop)

        world.InvokeAccessor = inventory_accessor
        host_read = reader._host

        def probe(key):
            calls.append(key)
            if failed_key == key and calls.count(key) <= failures:
                raise TimeoutError(f"fixture timeout in {key}")
            return world.model.snapshot.get(key)

        def read_host(snapshot, host, prefix, credentials, name):
            if prefix == "host.host-11":
                reader._capture(snapshot, prefix + ".drivers", ["Fake PowerCLI"], lambda: probe(prefix + ".drivers"))
                reader._capture(snapshot, prefix + ".disk_groups", ["Fake SDK"], lambda: probe(prefix + ".disk_groups"))
            host_read(snapshot, host, prefix, credentials, name)

        reader._host = read_host
        reader._policies = lambda cluster: probe("cluster.policies")
        reader.resolve_planned_dns = lambda snapshot, plan: snapshot
        return reader

    with monkeypatch.context() as patch:
        run_plan = commands.generate_plan
        patch.setattr(commands, "generate_plan", lambda args: run_plan(args, repository=repository, reader_factory=reader_factory))
        patch.setattr(commands, "credentials", lambda *args: (SimpleNamespace(), "fake-only"))
        patch.setattr(certificates, "read_certificate_fingerprint", lambda *args: world.plan["certificate_evidence"])
        code = main(["plan", "--vcenter", world.registry[0]["address"], "--user", "fixture",
                     "--cluster", world.plan["target"]["id"], "--new-host", world.plan["new_host"], "--output", str(path)])
    return code, read_json(path) if path.exists() else None, calls, waits


def test_a_plan_continues_when_peer_drivers_remain_unread(tmp_path, monkeypatch, capsys):
    code, document, calls, waits = plan_from_fake_reader(tmp_path, monkeypatch, "host.host-11.drivers", 2)
    assert code != 2 and document and document["plan"]["disk_groups"]
    assert calls.count("host.host-11.drivers") == 2 and waits == [3]
    assert calls.index("host.host-11.disk_groups") > calls.index("host.host-11.drivers")
    assert "new.ownership" in calls
    out = capsys.readouterr().out
    assert "[未能检查] H-07" in out and "[未能检查] H-08" in out
    assert "未读到：" in out and "fixture timeout in host.host-11.drivers" in out
    assert {"H-07", "H-08"} <= {row["code"] for row in document["required_confirmations"]}


def test_b_plan_continues_when_pbm_remains_unread(tmp_path, monkeypatch, capsys):
    code, document, calls, waits = plan_from_fake_reader(tmp_path, monkeypatch, "cluster.policies", 2)
    assert code != 2 and document and document["plan"]["disk_groups"]
    assert calls.count("cluster.policies") == 2 and waits == [3]
    assert calls.index("new.ownership") > calls.index("cluster.policies")
    assert document["snapshot"]["reads"]["cluster.policies"]["status"] == "error"
    out = capsys.readouterr().out
    assert "[未能检查] C-read/cluster.policies" in out and "fixture timeout in cluster.policies" in out
    assert not any(row["code"] == "C-read/cluster.policies" for row in document["required_confirmations"])


def test_c_plan_stops_when_new_host_disks_remain_unread(tmp_path, monkeypatch, capsys):
    code, document, calls, waits = plan_from_fake_reader(tmp_path, monkeypatch, "new.disks", 2)
    assert code == 2 and document is None
    assert calls.count("QueryDisksForVsan") == 2 and "new.ownership" not in calls and waits == [3]
    err = capsys.readouterr().err
    assert "读取失败" in err and "new.disks" in err and "fixture disk permission denied" in err
    assert "H-09" not in err and "P-05" not in err


def reconfirmation_fixture(key):
    world = FakeWorld()
    engine = world.engine(stop_after=11)
    engine.run()
    assert engine.status == "paused" and engine.current_step == 12
    baseline = engine.snapshot
    engine.status = "waiting_confirmation"
    engine.error = {"raw": "PlanOrStateChanged"}
    engine.stop_after = 12
    world.model.snapshot.failed(key, ["Fake SDK"], f"fixture read failure in {key}")
    return world, engine, baseline


def test_d_unread_alarms_only_need_item_confirmation_and_can_continue(monkeypatch, capsys):
    world, engine, baseline = reconfirmation_fixture("cluster.alarms")
    writes = len(world.calls)
    assert configuration_changes(baseline, world.model.snapshot) == []
    answers = iter(["确认", "现场验收员", "告警本次未读到"])
    prompts = []

    def answer(prompt):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("builtins.input", answer)
    commands.confirm_pending_cli(engine)
    out = capsys.readouterr().out
    assert "未能检查，需确认] C-15" in out and "未读到：" in out
    assert "方案或现状" not in out and "确已重新核对当前方案" not in "".join(prompts)
    assert engine.final_confirmations["C-15"]["operator"] == "现场验收员"
    assert engine.status == "paused" and engine.current_step == 13
    assert [row["method"] for row in world.calls[writes:]] == ["InitializeDiskMappings"]


def test_e_unread_new_base_stops_reconfirmation_without_diff_or_prompt(monkeypatch, capsys):
    world, engine, baseline = reconfirmation_fixture("new.base")
    writes = len(world.calls)
    engine.callback = commands._show_progress
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("incomplete critical evidence must not prompt"))
    commands.confirm_pending_cli(engine)
    out = capsys.readouterr().out
    assert engine.status == "failed" and engine.error["raw"] == READ_FAILED
    assert engine.error["read_failures"][0]["key"] == "new.base"
    assert not engine.state_changes() and not engine.final_findings and not engine.reconfirmation
    assert engine._expected_state == engine._state_fingerprint(baseline)
    assert len(world.calls) == writes and "new.base" in out and "阻断" not in out


def test_f_recovered_auxiliary_read_has_same_plan_and_checks_as_success(tmp_path, monkeypatch, capsys):
    world = FakeWorld()
    code, recovered, calls, waits = plan_from_fake_reader(tmp_path, monkeypatch, "host.host-11.drivers", 1, world=world)
    out = capsys.readouterr().out
    assert code != 2 and waits == [3] and calls.count("host.host-11.drivers") == 2
    assert recovered["snapshot"]["reads"]["host.host-11.drivers"]["status"] == "ok" and "fixture timeout" not in out
    _, normal, _, _ = plan_from_fake_reader(tmp_path, monkeypatch, None, 0, world=world)
    for key in ("target", "base", "network", "disk_groups", "license_id"):
        assert recovered["plan"][key] == normal["plan"][key]
    assert recovered["required_confirmations"] == normal["required_confirmations"]


def test_vsan_api_failure_retries_before_stopping_full_read(monkeypatch):
    world = FakeWorld()
    calls, waits, requests = [], [], []
    reader = offline_reader(world, calls, sleep=waits.append)

    def failed_request(url, **kwargs):
        requests.append(url)
        raise TimeoutError("fixture vSAN API timeout")

    monkeypatch.setattr(live, "urlopen", failed_request)
    monkeypatch.setattr(reader, "_vsan_objects", live.LiveReader._vsan_objects.__get__(reader))
    result = reader.read(world.plan["target"]["id"], world.plan["new_host"], "fixture-password-only")

    assert len(requests) == 2 and waits == [3]
    assert all(url.endswith("/sdk/vsanServiceVersions.xml") for url in requests)
    assert "new.ownership" not in calls
    with pytest.raises(ReadFailure, match="vc.vsan_api.*fixture vSAN API timeout"):
        require_read(result)


def test_existing_license_reference_distinguishes_empty_from_unread():
    waits, calls = [], []
    reader = live.LiveReader(live.Credentials("example.test", "fixture", "secret"), sleep=waits.append)
    vsan = SimpleNamespace(editionKey="vsan.enterprise", licenseKey="fixture-vsan-key", name="VMware vSAN Enterprise")
    peer = SimpleNamespace(_moId="host-11", name="esxi01")
    cluster = SimpleNamespace(_moId="domain-c8", host=[peer])

    def collect(*, denied):
        def assignments(entityId):
            calls.append(entityId)
            if entityId == cluster._moId:
                return [SimpleNamespace(entityId=entityId, assignedLicense=vsan)]
            if denied:
                raise PermissionError("fixture ESXi license permissions")
            return []

        reader._content = SimpleNamespace(licenseManager=SimpleNamespace(
            licenses=[vsan], licenseAssignmentManager=SimpleNamespace(QueryAssignedLicenses=assignments),
        ))
        snapshot = Snapshot()
        reader._licenses(snapshot, cluster)
        return snapshot

    key = "host.host-11.esxi_license"
    empty = collect(denied=False)
    assert empty.known(key) and empty.get(key) == {} and not waits
    require_read(empty)

    calls.clear()
    unread = collect(denied=True)
    assert calls.count(peer._moId) == 2 and waits == [3]
    with pytest.raises(ReadFailure, match=key):
        require_read(unread)


def test_focused_read_retries_and_stops_on_fresh_auxiliary_failure():
    world = FakeWorld()
    calls = []

    def refresh(step, snapshot):
        calls.append(step)
        snapshot.failed("new.time", ["SDK"], "fixture time unavailable")
        return snapshot

    world.backend._refresh_hook = refresh
    with pytest.raises(ReadFailure, match="new.time"):
        world.backend.refresh_before_step(8)
    assert calls == [8, 8] and not world.calls and world.backend.read().known("new.time")
    assert is_critical_read("new.unknown_future_field")


def test_unread_optional_does_not_hide_other_changes_or_known_capacity_drift():
    base = FakeWorld().source
    current = Snapshot.from_dict(base.to_dict())
    current.failed("cluster.capacity", ["SDK"], "fixture capacity timeout")
    saved = configuration_fingerprint(base)
    assert matches_configuration(current, saved, base)
    assert configuration_changes(base, current) == []

    current.get("new.base")["hostname"] = "renamed"
    assert not matches_configuration(current, saved, base)
    assert any("hostname" in row["path"] for row in configuration_changes(base, current))
    current = Snapshot.from_dict(base.to_dict())
    current.get("cluster.capacity")["used_percent"] = 95
    assert not matches_configuration(current, saved, base)


def test_full_record_resume_checks_new_unread_items_without_plan_change():
    world, engine, baseline = reconfirmation_fixture("cluster.alarms")
    engine.status, engine.error = "paused", None
    world.backend._snapshot = world.model.read()
    engine.resume(full_read=True)
    assert engine.status == "waiting_confirmation" and engine.reconfirmation["approved"]
    assert [f.code for f in engine._pending(engine.final_findings)] == ["C-15"]
    assert engine.state_changes() == []
    assert configuration_changes(baseline, engine.snapshot) == []


def test_fresh_auxiliary_failure_before_applying_approval_is_not_plan_drift():
    world = FakeWorld()
    engine = world.engine(stop_after=11)
    engine.run()
    engine.status, engine.error = "waiting_confirmation", {"raw": "PlanOrStateChanged"}
    engine.prepare_reconfirmation()
    assert not engine._pending(engine.final_findings)
    writes = len(world.calls)

    # Simulate a full load of current evidence between review and confirming.
    world.model.snapshot.failed("cluster.alarms", ["SDK"], "fixture alarms permission")
    world.backend._snapshot = world.model.read()
    engine.reconfirm(operator="现场验收员", prepared=True)
    assert engine.status == "waiting_confirmation" and engine.error["raw"] == "ReconfirmationRequired"
    assert engine.reconfirmation["approved"] and not engine.state_changes()
    assert [f.code for f in engine._pending(engine.final_findings)] == ["C-15"]
    assert len(world.calls) == writes


def test_full_final_check_preserves_original_block_for_unread_time():
    world = FakeWorld()
    engine = world.engine(stop_after=9)
    engine.run()
    writes = len(world.calls)
    original = world.backend._refresh_hook

    def refresh(step, snapshot):
        current = original(step, snapshot)
        if step == 10 and engine.current_substep == "逐项读回与大包 ping":
            current.failed("new.time", ["SDK"], "fixture final time timeout")
        return current

    world.backend._refresh_hook = refresh
    engine.resume()
    finding = next(f for f in engine.final_findings if f.code == "F-time")
    assert engine.status == "failed" and engine.error["raw"] == "FinalPrecheckBlocked"
    assert finding.grade == "block" and finding.unavailable and "fixture final time timeout" in finding.current
    assert len(world.calls) == writes
