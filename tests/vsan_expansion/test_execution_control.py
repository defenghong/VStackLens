from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from vstacklens.vsan_expansion.checks import host_checks
from vstacklens.vsan_expansion.executor.commands import generate_plan, real_command, risk_signature
from vstacklens.vsan_expansion.executor.engine import ExecutionEngine
from vstacklens.vsan_expansion.executor.fingerprints import configuration_fingerprint
from vstacklens.vsan_expansion.executor.insurance import allowed, normalize_address, require_allowed
from vstacklens.vsan_expansion.executor.scenarios import load_simulation
from vstacklens.vsan_expansion.fixtures import load_scene, example_plan
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.planning import network_template
from vstacklens.vsan_expansion.readers.certificates import read_certificate_fingerprint
from vstacklens.vsan_expansion.readers.live import Credentials
from vstacklens.vsan_expansion.store import Repository
from vstacklens.vsan_expansion.store.repository import read_json, write_json


@pytest.mark.parametrize("address,normalized", [("VC.EXAMPLE.TEST", "vc.example.test"), ("https://VC.EXAMPLE.TEST:443/", "vc.example.test"), ("vc.example.test.:8443", "vc.example.test:8443"), ("[::1]", "[::1]")])
def test_insurance_canonical_address_without_alias_resolution(address, normalized):
    assert normalize_address(address) == normalized


@pytest.mark.parametrize("address", ["http://vc.example.test", "https://user:password@vc.example.test", "vc.example.test/api", "vc.example.test?x=y", "vc.example.test:0"])
def test_bad_insurance_addresses_are_rejected(address):
    with pytest.raises(ValueError):
        normalize_address(address)


def test_insurance_requires_both_nonempty_address_and_instance_identity():
    s = load_scene("standard")
    row = {"address": s.origin["vcenter"], "instance_uuid": s.get("vc.about")["instance_uuid"]}
    assert not allowed(s, [])
    assert allowed(s, [row])
    assert not allowed(s, [{**row, "instance_uuid": "different"}])
    assert not allowed(s, [{**row, "address": "other.example.test"}])
    with pytest.raises(PermissionError):
        require_allowed(s, [])


def test_clock_sampling_does_not_revoke_same_ntp_risk_but_threshold_crossing_does():
    from vstacklens.vsan_expansion.checks.rules import dt
    s = load_scene("standard")
    s.get("new.base")["ntpd_running"] = False
    first = next(f for f in host_checks(s, network_template(s)) if f.code == "H-10")
    later = Snapshot.from_dict(s.to_dict())
    for key in ("new.time", "vc.time"):
        later.reads[key].value = (dt(later.get(key)) + timedelta(seconds=15)).isoformat()
    second = next(f for f in host_checks(later, network_template(later)) if f.code == "H-10")
    assert first.fingerprint == second.fingerprint
    assert risk_signature(first) == risk_signature(second)
    later.reads["new.time"].value = (dt(later.get("vc.time")) + timedelta(seconds=61)).isoformat()
    changed = next(f for f in host_checks(later, network_template(later)) if f.code == "H-10")
    assert changed.fingerprint != first.fingerprint


def test_configuration_fingerprint_excludes_sampling_and_harmless_quota_counters():
    from vstacklens.vsan_expansion.checks.rules import dt
    s = load_scene("standard")
    changed = Snapshot.from_dict(s.to_dict())
    for key in ("new.time", "vc.time"):
        changed.reads[key].value = (dt(changed.get(key)) + timedelta(seconds=2)).isoformat()
    changed.get("cluster.capacity")["used_percent"] = 45
    for row in changed.get("vc.licenses"):
        row["used"] += 1
        row["remaining"] -= 1
    assert configuration_fingerprint(changed) == configuration_fingerprint(s)
    changed.get("cluster.capacity")["used_percent"] = 81
    assert configuration_fingerprint(changed) != configuration_fingerprint(s)


def test_certificate_helper_only_reads_tls_and_returns_pinned_fingerprints(monkeypatch):
    import vstacklens.vsan_expansion.readers.certificates as module
    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def getpeercert(self, binary_form=False):
            assert binary_form
            return b"fake-peer-certificate"
    class Context:
        def wrap_socket(self, connection, server_hostname):
            assert server_hostname == "esxi.example.test"
            return connection
    calls = []
    monkeypatch.setattr(module.socket, "create_connection", lambda endpoint, timeout: calls.append((endpoint, timeout)) or Socket())
    monkeypatch.setattr(module, "create_ssl_context", lambda: Context())
    result = read_certificate_fingerprint("https://esxi.example.test", 7)
    assert calls == [(("esxi.example.test", 443), 7)]
    assert len(result["sha1"].split(":")) == 20 and len(result["sha256"].split(":")) == 32


def test_sidecar_evidence_is_hash_bound_and_raw_fixture_remains_unasserted():
    folder = Path(__file__).with_name("fixtures_batch3")
    raw, _, _ = load_simulation(archive=folder / "sample-original.json", vmk_ips={"vsan": "10.20.20.40", "vmotion": "10.20.30.40"})
    fixed, plan, _ = load_simulation(archive=folder / "sample-stats-green.json", vmk_ips={"vsan": "10.20.20.40", "vmotion": "10.20.30.40"})
    assert raw.get("new.ownership").get("esxi_license_id") is None
    assert fixed.get("new.ownership")["esxi_license_id"] == plan["license_id"]
    assert "用户提供事实" in fixed.origin["simulation_evidence"]["source"]
    assert raw.origin.get("simulation_evidence") is None


def test_disallowed_real_execution_never_requests_password_or_builds_backend(tmp_path, monkeypatch):
    import vstacklens.vsan_expansion.executor.commands as module
    s = load_scene("standard")
    s.origin["mode"] = "live"
    doc = {"kind": "execution-plan", "snapshot": s.to_dict(), "plan": example_plan(s)}
    path = write_json(tmp_path / "plan.json", doc)
    def forbidden(*args, **kwargs):
        raise AssertionError("保险拒绝后不能读取凭据、连接或构造写后端")
    monkeypatch.setattr(module, "credentials", forbidden)
    with pytest.raises(PermissionError):
        real_command(NS(plan=str(path), record=None), repository=Repository(tmp_path / "local"), reader_factory=forbidden, backend_factory=forbidden)


def test_real_cli_plan_edit_execute_and_new_backend_record_undo(tmp_path, monkeypatch, capsys):
    # Native SDK specs/objects are real, but their SOAP stub and clock are fake.
    from test_live_backend import FakeWorld
    from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
    import vstacklens.vsan_expansion.readers.certificates as certs
    import vstacklens.vsan_expansion.executor.commands as commands
    world = FakeWorld("vds")
    world.model.snapshot.origin["mode"] = "live"
    repo = Repository(tmp_path / "local")
    repo.save_allowed_vcenters(world.registry)
    monkeypatch.setenv("VSX_VC_PWD", "VC-SECRET")
    monkeypatch.setenv("VSX_ESX_PWD", "ESXI-SECRET")
    monkeypatch.setattr(certs, "read_certificate_fingerprint", lambda *a: world.plan["certificate_evidence"])
    class Reader:
        def __init__(self, *args, **kwargs): pass
        def read(self, *args): return world.model.read()
        def final_pings(self, *args): return world.pings(*args)
    plan_path = tmp_path / "plan.json"
    generate_plan(NS(vcenter=world.source.origin["vcenter"], user="engineer", cluster=world.plan["target"]["id"], new_host=world.plan["new_host"], output=str(plan_path)), repository=repo, reader_factory=Reader)
    document = read_json(plan_path)
    for key, row in document["plan"]["network"]["vmks"].items():
        row["ip"] = world.plan["network"]["vmks"][key]["ip"]
    commands.confirmation_document(document,Snapshot.from_dict(document["snapshot"]),document["plan"])
    for row in document["required_confirmations"]:
        row.update(confirmed=True, operator="验收工程师",confirmation_party="工程师")
    write_json(plan_path, document)
    def backend_factory(credentials, snapshot, plan, **kwargs):
        world.plan = deepcopy(plan)
        world.model.plan = deepcopy(plan)
        backend = LiveBackend(credentials, snapshot, plan, world.registry, new_password=kwargs["new_password"], reader=Reader(), handles=world.handles,
                              refresh=world.refresh, clock=world.clock, sleep=world.clock.sleep, poll_interval=1)
        world.backend = backend
        original = backend._invoke
        def invoke(op, *args):
            world.pending = op
            return original(op, *args)
        backend._invoke = invoke
        return backend
    execute = NS(command="execute", plan=str(plan_path), record=None, stop_after=8, retry=False, continue_execution=False)
    assert real_command(execute, repository=repo, reader_factory=Reader, backend_factory=backend_factory) == 0
    files = list((repo.root / "executions").glob("*.json"))
    assert len(files) == 1
    record = files[0].stem
    saved = repo.load_execution_state(record)
    assert saved["status"] == "paused" and saved["current_step"] == 9
    assert saved["backend_state"]["created"]["vmks"]
    assert "VC-SECRET" not in plan_path.read_text(encoding="utf-8")
    assert "VC-SECRET" not in files[0].read_text(encoding="utf-8")
    undo = NS(command="undo", plan=None, record=record, yes=True, list=False)
    assert real_command(undo, repository=repo, reader_factory=Reader, backend_factory=backend_factory) == 0
    restored = repo.load_execution_state(record)
    assert restored["status"] == "rolled_back", restored["error"]
    assert restored["host_state"]["in_vcenter"] is False and restored["host_state"]["maintenance"] is False
    assert "VC-SECRET" not in capsys.readouterr().out


def test_restore_rejects_another_uuid_even_if_both_are_in_allowlist():
    from test_live_backend import FakeWorld
    w = FakeWorld()
    w.model.snapshot.origin["mode"] = "live"
    engine = w.engine(stop_after=3)
    engine.run()
    saved = engine.report()
    changed = w.backend.read()
    changed.get("vc.about")["instance_uuid"] = "other-instance"
    w.backend._snapshot = changed
    registry = [*w.registry, {"address": changed.origin["vcenter"], "instance_uuid": "other-instance"}]
    before = len(w.calls)
    with pytest.raises(PermissionError, match="身份"):
        ExecutionEngine.restore(saved, backend=w.backend, allowed_vcenters=registry)
    assert len(w.calls) == before


def test_approvals_survive_real_read_source_and_proxy_name_changes():
    from test_live_backend import FakeWorld
    w = FakeWorld()
    w.model.snapshot.origin["mode"] = "live"
    w.source.get("new.identity")["build"] = "23900000"
    w.model.snapshot.get("new.identity")["build"] = "23900000"
    w.backend._snapshot = Snapshot.from_dict(w.source.to_dict())
    w.backend.initial = Snapshot.from_dict(w.source.to_dict())
    refresh = w.refresh
    def native_view(step, snapshot):
        current = refresh(step, snapshot)
        current.get("new.identity")["name"] = "192.0.2.14"
        current.get("new.ownership")["fault_domain"] = ""
        for key in ("new.identity", "new.base", "new.network", "new.runtime", "new.vsan"):
            current.reads[key].sources = ["真实定点 SDK 读取，来源文字与通用读取不同"]
        return current
    w.backend._refresh_hook = native_view
    engine = w.engine(stop_after=8)
    engine.run()
    assert engine.status == "paused", (engine.error, [(f.code, f.current) for f in engine.final_findings])


def test_health_approval_ignores_green_counters_but_tracks_new_affected_objects():
    from vstacklens.vsan_expansion.checks import cluster_checks
    s = load_scene("standard")
    health = s.get("cluster.health")
    health["tests"] += [
        {"id": "com.vmware.vsan.health.test.hcldbuptodate", "name": "HCL DB", "status": "red", "details": [{"time": "old"}]},
        {"id": "controlleronhcl", "name": "Controller", "status": "yellow", "details": [{"host": "host-11"}]},
    ]
    first = next(f for f in cluster_checks(s) if f.code == "C-04")
    health["tests"][-2]["details"][0]["time"] = "new"
    health["tests"][0]["details"] = {"normal_counter": 1234}
    second = next(f for f in cluster_checks(s) if f.code == "C-04")
    assert first.fingerprint == second.fingerprint
    health["tests"][-1]["details"].append({"host": "host-13"})
    third = next(f for f in cluster_checks(s) if f.code == "C-04")
    assert third.fingerprint != first.fingerprint


def test_undo_failure_cannot_be_retried_as_an_execution_step():
    from vstacklens.vsan_expansion.executor.cli import make_engine
    engine = make_engine(confirm_all=True)
    engine.callback = lambda event: engine.pause_after_current() if event["action"] == "步骤完成" and event["step"] == 8 else None
    engine.run()
    engine.environment.snapshot.get("new.network")["vmks"][-1]["ip"] = "198.18.30.222"
    engine.rollback(confirm=True)
    assert engine.phase == "undo" and engine.status == "failed"
    before = len(engine.log)
    with pytest.raises(PermissionError, match="撤销"):
        engine.retry()
    assert len(engine.log) == before


def test_cli_new_risk_requires_individual_confirmation_and_named_operator(monkeypatch):
    from vstacklens.vsan_expansion.executor.cli import make_engine
    from vstacklens.vsan_expansion.executor.commands import confirm_pending_cli
    engine = make_engine("final-confirm", confirm_all=True)
    engine.run()
    assert engine.status == "waiting_confirmation"
    replies = iter(["确认", "复核工程师", "已核对新告警"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(replies))
    confirm_pending_cli(engine)
    assert engine.status == "waiting_exit"
    assert engine.final_confirmations["C-15"]["operator"] == "复核工程师"


def test_stop_after_thirteen_still_leaves_second_confirmation_available():
    from vstacklens.vsan_expansion.executor.cli import make_engine
    engine = make_engine(confirm_all=True)
    engine.stop_after = 13
    engine.run()
    assert engine.status == "waiting_exit" and engine.current_step == 14


@pytest.mark.parametrize("scene", ["standard", "vds", "shared-vmk"])
def test_real_readback_normalization_handles_slot_aliases_and_new_vds_port_keys(scene):
    from test_live_backend import FakeWorld
    w = FakeWorld(scene)
    w.model.snapshot.origin["mode"] = "live"
    refresh = w.refresh
    def readback(step, snapshot):
        current = refresh(step, snapshot)
        for sw in current.get("new.network", {}).get("switches", []):
            if sw.get("type") == "vss":
                slots = {u.get("nic"): u.get("name") for u in sw.get("uplinks", [])}
                for policy in [sw.get("teaming", {}), *(p.get("teaming", {}) for p in sw.get("portgroups", []))]:
                    for role in ("active", "standby", "unused"):
                        policy[role] = [slots.get(value, value) for value in policy.get(role, [])]
            else:
                for index, uplink in enumerate(sw.get("uplinks", [])):
                    uplink["port_key"] = f"new-member-port-{index}"
        return current
    w.backend._refresh_hook = readback
    engine = w.engine()
    engine.run()
    assert engine.status == "waiting_exit", engine.error
    engine.exit_maintenance(confirm=True)
    assert engine.status == "completed"


def test_native_vss_policy_builder_translates_old_logical_slots_to_physical_nics():
    from test_live_backend import FakeWorld
    w = FakeWorld()
    switch = next(s for s in w.source.get("host.host-11.network")["switches"] if s["name"] == "vSwitch-Storage")
    assert switch["teaming"]["active"] == ["uplink1", "uplink2"]
    spec = w.backend._switch_spec(switch)
    assert list(spec.policy.nicTeaming.nicOrder.activeNic) == ["vmnic2", "vmnic3"]
