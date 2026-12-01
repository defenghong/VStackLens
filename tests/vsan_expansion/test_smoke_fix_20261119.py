"""Read error and maintenance boundaries with local snapshots and fake SDK."""
from copy import deepcopy
from datetime import datetime, UTC
from types import SimpleNamespace

import pytest
from pyVmomi import vim

from test_live_backend import FakeWorld
from vstacklens.vsan_expansion.__main__ import main
from vstacklens.vsan_expansion.checks import host_checks
from vstacklens.vsan_expansion.executor import commands, live_backend
from vstacklens.vsan_expansion.executor.cli import make_engine, run_scenario
from vstacklens.vsan_expansion.executor.fingerprints import configuration_changes
from vstacklens.vsan_expansion.executor.maintenance import MAINTENANCE_REQUIRED
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.planning import validate_plan
from vstacklens.vsan_expansion.read_status import READ_FAILED
from vstacklens.vsan_expansion.readers.live import Credentials, LiveReader


def offline_reader(world, calls, *, connection_failures=0, disk_failure=False, **kwargs):
    """Use LiveReader.read and its real retry logic with in-memory collection."""
    world.existing_hosts = [vim.HostSystem(host_id, world) for host_id in world.source.get("cluster.host_ids")]
    access = world.InvokeAccessor

    def read_property(obj, prop):
        if obj in world.existing_hosts and prop.name == "name":
            return world.source.get(f"host.{obj._moId}.identity")["name"]
        return access(obj, prop)

    world.InvokeAccessor = read_property

    class Reader(LiveReader):
        def _connect(self, server, username, password):
            calls.append(server)
            if username == "root" and calls.count(server) <= connection_failures:
                raise TimeoutError("fixture ESXi timeout")
            return SimpleNamespace(capability=SimpleNamespace(supportedEVCMode=[]),
                                   CurrentTime=lambda: datetime.now(UTC)), object()

        def _discover_connected(self, snapshot):
            snapshot.reads.update({key: deepcopy(row) for key, row in world.model.read().reads.items()
                                   if not key.startswith("new.")})
            self._inventory = [world.cluster]

        def _objects(self, content, types):
            return [world.host]

        def _host(self, snapshot, host, prefix, credentials, name):
            if prefix != "new":
                return
            for key, row in world.model.read().reads.items():
                if key.startswith("new.") and key not in ("new.connection", "new.disks"):
                    snapshot.reads[key] = deepcopy(row)

            def disks():
                calls.append("QueryDisksForVsan")
                if disk_failure:
                    raise PermissionError("fixture disk permission denied")
                return world.model.snapshot.get("new.disks")

            self._capture(snapshot, "new.disks", ["QueryDisksForVsan"], disks)

        def _dvs_indexes(self, snapshot):
            pass

        def _all_vmk_addresses(self, snapshot):
            pass

        def _vsan_objects(self, snapshot):
            return {}

        def _cluster(self, snapshot, target, hosts, mos):
            pass

        def _licenses(self, snapshot, target):
            pass

        def _new_license(self, snapshot):
            pass

        def _ownership(self, host, target):
            calls.append("new.ownership")
            return world.model.snapshot.get("new.ownership")

        def _evc(self, *args):
            return {}

        def _vlcm(self, cluster):
            return world.model.snapshot.get("cluster.vlcm")

        def _policies(self, cluster):
            return world.model.snapshot.get("cluster.policies")

        def _read_current_dns(self, snapshot, address):
            pass

    return Reader(Credentials(world.registry[0]["address"], "test", "fake"), **kwargs,
                  connector=lambda **kw: pytest.fail("must stay offline"), disconnector=lambda service: None)


@pytest.mark.parametrize("case", ["timeout_once", "timeout_twice", "disks_only"])
def test_reconfirmation_retries_only_failed_read_and_never_prompts_on_failure(monkeypatch, capsys, case):
    world = FakeWorld()
    engine = world.engine(stop_after=11)
    engine.run()
    assert engine.status == "paused" and engine.current_step == 12
    count = len(world.calls)
    boundary = engine._expected_state
    reads = []
    world.backend._refresh_hook = None
    params = {"connection_failures": 1 if case == "timeout_once" else 2 if case == "timeout_twice" else 0,
              "disk_failure": case == "disks_only"}
    monkeypatch.setattr(live_backend, "LiveReader", lambda credentials, **kwargs: offline_reader(world, reads, **params, **kwargs))
    engine.status = "waiting_confirmation"
    engine.error = {"raw": "PlanOrStateChanged"}
    engine.callback = commands._show_progress
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or "")

    commands.confirm_pending_cli(engine)

    assert len(world.calls) == count
    assert reads.count(world.registry[0]["address"]) == 1
    assert reads.count(engine.plan["new_host"]) == (1 if case == "disks_only" else 2)
    assert reads.count("QueryDisksForVsan") == (2 if case == "disks_only" else 1 if case == "timeout_once" else 0)
    assert reads.count("new.ownership") == (1 if case == "timeout_once" else 0)
    output = capsys.readouterr().out
    if case == "timeout_once":
        assert engine.status == "waiting_confirmation" and engine.error["raw"] == "ReconfirmationRequired", engine.error
        assert len(prompts) == 1 and "读取失败" not in output
    else:
        key = "new.disks" if case == "disks_only" else "new.connection"
        assert engine.status == "failed" and engine.error["raw"] == READ_FAILED
        assert [row["key"] for row in engine.error["read_failures"]] == [key]
        assert not prompts and not engine.final_findings and not engine.state_changes()
        assert engine._expected_state == boundary
        assert "未读到" in output and key in output and engine.plan["new_host"] in output
        assert "阻断" not in output and "H-09" not in output and "P-05" not in output
        assert "fixture" in output and "请检查网络" in output
        params.update(connection_failures=0, disk_failure=False)
        commands.confirm_pending_cli(engine)
        assert engine.status == "waiting_confirmation" and engine.error["raw"] == "ReconfirmationRequired"
        assert len(prompts) == 1 and len(world.calls) == count


def test_first_precheck_and_final_check_keep_read_failures_out_of_findings(capsys):
    assert main(["precheck", "--offline", "read-failure"]) == 2
    output = capsys.readouterr().out
    assert "读取失败" in output and "未读到" in output and "| 编号 |" not in output

    world = FakeWorld()
    engine = world.engine(stop_after=9)
    engine.run()
    count = len(world.calls)
    final_reads = []
    original = world.backend._refresh_hook

    def refresh(step, snapshot):
        answer = original(step, snapshot)
        if step == 10 and engine.current_substep == "逐项读回与大包 ping":
            final_reads.append(step)
            answer.failed("new.disks", ["QueryDisksForVsan"], "NoPermission: fixture denied")
        return answer

    world.backend._refresh_hook = refresh
    engine.resume()

    assert final_reads == [10, 10]
    assert engine.status == "failed" and engine.current_step == 10
    assert engine.error["raw"] == READ_FAILED and engine.steps[9]["status"] == "未读到"
    assert not engine.final_findings and not engine.state_changes()
    assert len(world.calls) == count


def test_unread_disk_is_distinct_from_verified_empty_inventory():
    world = FakeWorld()
    unread = Snapshot.from_dict(world.source.to_dict())
    unread.failed("new.disks", ["SDK"], "NoPermission")
    empty = Snapshot.from_dict(world.source.to_dict())
    empty.put("new.disks", [], "SDK")
    for code, check in (
        ("H-09", lambda s: host_checks(s)),
        ("P-05", lambda s: validate_plan(s, world.plan)),
    ):
        failed = next(f for f in check(unread) if f.code == code)
        assert failed.unavailable and failed.grade != "block" and "未读到" in failed.current
        assert next(f for f in check(empty) if f.code == code).grade == "block"
    assert configuration_changes(world.source, unread) == []
    assert configuration_changes(world.source, empty)


def test_offline_step8_maintenance_loss_stops_remaining_writes_until_manual_restore():
    result = run_scenario("maintenance-lost-step8", confirm_all=True)
    assert result["status"] == "failed" and result["error"]["raw"] == MAINTENANCE_REQUIRED
    step8 = [entry for entry in result["log"] if entry["step"] == 8]
    assert len(step8) == 2 and step8[0]["status"] == "completed" and step8[1]["status"] == "rejected"
    assert not step8[1]["changes"] and not any(entry["step"] > 8 for entry in result["log"])
    engine = make_engine("maintenance-lost-step8", confirm_all=True)
    engine.run()
    count = len(engine.log)
    engine.manual_continue()
    assert engine.status == "blocked" and len(engine.log) == count
    engine.environment.snapshot.get("new.runtime")["maintenance"] = True
    engine.manual_continue()
    assert engine.status == "waiting_exit"
    assert not any(entry["step"] == 3 for entry in engine.log[count:])


@pytest.mark.parametrize("direction", ["execute", "undo"])
def test_live_gate_checks_native_runtime_immediately_before_each_write(direction):
    world = FakeWorld("vds")
    engine = world.engine(stop_after=8)
    old_invoke = world.backend._invoke
    was_injected = False
    sdk_method = "HostVirtualNicManager.SelectVnicForNicType" if direction == "execute" else "HostNetworkSystem.RemoveVirtualNic"

    def invoke(op, *args):
        nonlocal was_injected
        if op.direction == direction and op.method == sdk_method and not was_injected:
            assert world.backend.read().get("new.runtime")["maintenance"] is True
            world.model.snapshot.get("new.runtime")["maintenance"] = False
            was_injected = True
        return old_invoke(op, *args)

    world.backend._invoke = invoke
    engine.run()
    if direction == "undo":
        assert engine.status == "paused"
        undo_started_at = len(world.calls)
        engine.rollback(confirm=True)
        assert len(world.calls) == undo_started_at
    else:
        assert sum(call["method"] == "AddVirtualNic" for call in world.calls) == 1
        assert not any(call["method"] == "SelectVnicForNicType" for call in world.calls)
    assert was_injected and engine.status == "failed"
    assert engine.error["raw"] == MAINTENANCE_REQUIRED
    assert engine.log[-1]["status"] == "rejected" and engine.log[-1]["changes"] == []
