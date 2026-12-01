"""Fake SDK coverage of the four 11-20 acceptance findings."""
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim

from test_live_backend import FakeWorld
from vstacklens.vsan_expansion.__main__ import main
from vstacklens.vsan_expansion.executor import commands
from vstacklens.vsan_expansion.executor.fingerprints import FINGERPRINT_VERSION, configuration_fingerprint
from vstacklens.vsan_expansion.executor.operations import OperationError
from vstacklens.vsan_expansion.readers import certificates
from vstacklens.vsan_expansion.readers.live import LiveReader
from vstacklens.vsan_expansion.store import Repository
from vstacklens.vsan_expansion.store.repository import write_json


@pytest.mark.parametrize("actual,status", [("esxi-40", "不一致"), ("localhost", "已恢复"), (None, "未能核实")])
def test_undo_successful_task_still_needs_actual_esxi_hostname(actual, status):
    w = FakeWorld()
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    w.model.snapshot.get("new.base").update(hostname="localhost", domain="")
    before = w.model.read()
    w.model.snapshot.get("new.base")["hostname"] = "esxi-40"
    after = w.model.read()
    w.backend.reader.read_actual_hostname = lambda *args: (
        {"hostname": actual, "domain": ""} if actual else {}
    )
    dispatch = w.backend._invoke

    def successful_task(op, *args):
        dispatch(op, *args)
        w.tasks["task-undo-name"] = NS(state="success", error=None)
        return vim.Task("task-undo-name", w)

    w.backend._invoke = successful_task
    if status == "已恢复":
        assert w.backend.undo_step(before, after, 4, "FakeSDK")["results"][0]["status"] == "completed"
    else:
        with pytest.raises(OperationError, match="LiveUndoHostname") as exc:
            w.backend.undo_step(before, after, 4, "FakeSDK")
        assert "ESXi 核对" in exc.value.explanation
        assert w.backend.log[-1]["status"] == "failed"
    row = w.backend.log[-1]
    evidence = row["hostname_verification"]
    assert row["task_id"] == "task-undo-name" and w.backend.pending_tasks[-1]["status"] == "completed"
    assert evidence["status"] == status and evidence["vcenter_before"]["hostname"] == "esxi-40"
    assert evidence["vcenter_after"]["hostname"] == "localhost"
    assert evidence["direct_source"].startswith("ESXi 直连")
    assert len(w.calls) == 1
    if status != "已恢复":
        with pytest.raises(OperationError, match="LiveUndoHostname"):
            w.backend.undo_step(before, after, 4, "FakeSDK")
        w.backend.reader.read_actual_hostname = lambda *args: {"hostname": "localhost", "domain": ""}
        assert w.backend.undo_step(before, after, 4, "FakeSDK")["already_restored"]
        assert len(w.calls) == 1


def test_direct_hostname_read_binds_uuid_and_accepts_unset_domain():
    observed = []
    def run(*args, **kwargs):
        observed.append((args, kwargs))
        return {"HostName": "localhost", "FullyQualifiedDomainName": "localhost"}
    reader = LiveReader(NS(password=""), powercli=NS(run=run))
    assert reader.read_actual_hostname("https://esxi.test:9443", "test-root", "test-uuid") == {
        "hostname": "localhost", "domain": "",
    }
    assert observed[0][0][-1] == "hostname"
    assert observed[0][1] == {"host_uuid": "test-uuid", "port": 9443}


def fake_cli(tmp_path, monkeypatch):
    w = FakeWorld()
    w.model.snapshot.origin["mode"] = "live"
    repository = Repository(tmp_path / "local")
    repository.save_allowed_vcenters(w.registry)
    snapshot = w.model.read()
    plan_doc = {"kind": "execution-plan", "plan": w.plan, "snapshot": snapshot.to_dict(),
                "fingerprint_version": FINGERPRINT_VERSION, "baseline_fingerprint": configuration_fingerprint(snapshot)}
    commands.confirmation_document(plan_doc, snapshot, w.plan)
    for row in plan_doc["required_confirmations"]:
        row.update(confirmed=True, operator="FakeSDK", confirmation_party="工程师")
    path = tmp_path / "plan.json"
    write_json(path, plan_doc)
    original = commands.real_command
    monkeypatch.setattr(commands, "credentials", lambda *args: (w.backend.credentials, "ESXI-SECRET"))
    monkeypatch.setattr(certificates, "read_certificate_fingerprint", lambda *args: w.plan["certificate_evidence"])
    monkeypatch.setattr(commands, "real_command", lambda args: original(
        args, repository=repository, reader_factory=lambda *a, **k: NS(read=lambda *a: w.model.read()),
        backend_factory=lambda *args, **kwargs: w.backend))
    return w, repository, path


@pytest.mark.parametrize("stop_after", [False, True])
def test_execute_waiting_exit_returns_zero(tmp_path, monkeypatch, capsys, stop_after):
    w, repository, path = fake_cli(tmp_path, monkeypatch)
    args = ["execute", "--plan", str(path)]
    if stop_after:
        args += ["--stop-after", "13"]
    assert main(args) == 0
    record = next((repository.root / "executions").glob("*.json")).stem
    assert repository.load_execution_state(record)["status"] == "waiting_exit"
    out = capsys.readouterr().out
    assert f"exit-maintenance --record {record}" in out and "退出码 0" in out
    w.model.snapshot.failed("new.base", ["Fake SDK"], "fixture read failure")
    calls = len(w.calls)
    assert main(["exit-maintenance", "--record", record]) == 2
    assert "读取失败" in capsys.readouterr().out and len(w.calls) == calls


def test_step13_yellow_prompts_continue_and_early_exit_emits_no_write(tmp_path, monkeypatch, capsys):
    w, repository, path = fake_cli(tmp_path, monkeypatch)
    health = w.native_health

    def yellow():
        w.model.snapshot.get("cluster.health")["tests"].append(
            {"id": "stats-db", "name": "Stats DB object conflicts", "status": "yellow"})
        return health()

    w.native_health = yellow
    assert main(["execute", "--plan", str(path)]) == 1
    record = next((repository.root / "executions").glob("*.json")).stem
    state = repository.load_execution_state(record)
    assert state["status"] == "waiting_confirmation" and state["current_step"] == 13
    output = capsys.readouterr().out
    assert all(text in output for text in ("等待人工确认", "J-13-health", "Stats DB object conflicts",
                                          f"execute --record {record} --continue", "退出码 1"))
    before = len(w.calls)
    assert main(["exit-maintenance", "--record", record]) == 1
    assert "状态不允许" in capsys.readouterr().err and len(w.calls) == before


def test_execute_hostname_drift_names_values_and_read_sources(tmp_path, monkeypatch, capsys):
    w, _, path = fake_cli(tmp_path, monkeypatch)
    base = dict(w.model.snapshot.get("new.base"), hostname="esxi-40-changed")
    w.model.snapshot.put("new.base", base, "本次假 SDK 主机配置")
    assert main(["execute", "--plan", str(path)]) == 1
    error = capsys.readouterr().err
    assert all(text in error for text in ("基线不一致", "主机名期望", "esxi-40-changed", "本次假 SDK 主机配置", "人工更正"))
    assert not w.calls
