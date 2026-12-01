from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from uuid import uuid4

from ..checks import cluster_checks, host_checks
from ..model import now
from ..read_status import READ_FAILED, critical_read_failures
from ..planning import manual_steps, network_template, validate_plan
from ..planning.preparation import manual_fingerprint
from ..store import Repository
from ..store.repository import write_json
from .engine import SimulationEngine
from .operations import Operation, OperationError
from .scenarios import load_simulation, SCENARIOS


def make_engine(name="standard", *, archive=None, fault=None, confirm_all=False, event_callback=None, vmk_ips=None, hostname=None):
    s, plan, selected_fault = load_simulation(name, archive, fault, vmk_ips)
    if hostname is not None:
        plan["base"]["hostname"] = hostname
    findings = [*cluster_checks(s), *host_checks(s, network_template(s, plan.get("template_host", ""))), *validate_plan(s, plan)]
    confirmations = {f.code: {"fingerprint": f.fingerprint, "operator": "模拟", "at": now(), "note": "模拟命令行显式自动确认"} for f in findings if f.grade == "confirm"} if confirm_all else {}
    manuals = {m["id"]: {"status": "manual", "confirmation_party":"工程师","operator": "模拟", "at": now(), "note":"模拟命令行显式确认","label": "模拟人工确认","fingerprint":manual_fingerprint(s,m,findings)} for m in manual_steps(s, plan, findings) if m["stage"] == "before"} if confirm_all else {}
    engine = SimulationEngine(s, plan, operator="模拟" if confirm_all else "模拟操作员", confirmations=confirmations, manual_states=manuals,
                              fault=selected_fault, event_callback=event_callback)
    return engine


def run_scenario(name, *, archive=None, fault=None, confirm_all=False, exit_maintenance=False, vmk_ips=None, hostname=None):
    engine = make_engine(name, archive=archive, fault=fault, confirm_all=confirm_all, vmk_ips=vmk_ips, hostname=hostname)
    checkpoints = []
    def checkpoint():
        checkpoints.append({"status": engine.status, "step": engine.current_step, "substep": engine.current_substep, "error": deepcopy(engine.error), "writes": len(engine.log)})
    if name.startswith("unauthorized-"):
        method = "UnapprovedOperation" if name == "unauthorized-method" else "HostNetworkSystem.UpdateVirtualSwitch"
        target = {"type": "HostNetworkSystem", "id": "existing-host", "host": "existing-host"}
        try:
            engine.environment.apply(Operation(7, method, target, {}, "越权演练"))
        except OperationError as exc:
            engine.status = "blocked"
            engine.error = {"raw": exc.raw, "explanation": exc.explanation}
            checkpoint()
    else:
        if name == "rollback":
            engine.callback = lambda event: engine.pause_after_current() if event["action"] == "步骤完成" and event["step"] == 8 else None
        engine.run()
        checkpoint()
        if name in ("timeout-added", "network-failure") and engine.status == "failed":
            engine.retry()
            checkpoint()
        if engine.status == "waiting_manual" and confirm_all:
            engine.environment.perform_manual("management_migration")
            engine.manual_continue()
            checkpoint()
        if engine.status == "waiting_confirmation" and confirm_all and engine.final_findings:
            for finding in list(engine.final_findings):
                if finding.grade == "confirm" and engine.status == "waiting_confirmation":
                    engine.confirm_final(finding.code, True, "模拟显式确认最终检查差异")
            checkpoint()
        if name == "rollback" and engine.status == "paused":
            engine.rollback(confirm=True)
            checkpoint()
        if engine.status == "waiting_exit" and exit_maintenance:
            engine.exit_maintenance(confirm=True)
            checkpoint()
    report = engine.report()
    report["scenario"] = Path(archive).name if archive else name
    report["simulation_template"] = name
    report["scenario_label"] = Path(archive).name if archive else SCENARIOS[name][2]
    report["checkpoints"] = checkpoints
    failed_read = (engine.error or {}).get("raw") == READ_FAILED or critical_read_failures(engine.snapshot)
    report["exit_code"] = 2 if failed_read else 0 if engine.status in ("completed", "rolled_back", "waiting_exit") else 1
    return report


def simulate(args):
    name = args.offline or "standard"
    vmk_ips = {}
    for value in getattr(args, "vmk_ip", None) or []:
        if "=" not in value:
            raise ValueError("--vmk-ip 需为规划键=IP，例如 vsan=10.20.20.40")
        key, ip = value.split("=", 1)
        vmk_ips[key] = ip
    result = run_scenario(name, archive=args.archive, fault=args.fault, confirm_all=args.confirm_all,
                          exit_maintenance=args.exit_maintenance, vmk_ips=vmk_ips, hostname=getattr(args, "hostname", None))
    output = Path(args.output) if args.output else Repository().root / "results" / f"simulate-{uuid4().hex}.json"
    write_json(output, result)
    print("# vSAN 模拟执行，不连接环境\n")
    print(f"场景：{result['scenario_label']}；状态：{result['status']}；当前第 {result['current_step']} 步\n")
    if result["snapshot"]["origin"].get("simulation_evidence"):
        print("模拟补充证据：用户提供事实，非存档SDK读取；仅应用于哈希绑定的测试夹具。")
    print("| 步骤 | 操作 | 状态 | 子步骤／错误 |\n|---|---|---|---|")
    for row in result["steps"]:
        error = (row.get("error") or {}).get("raw", "")
        print(f"| {row['number']} | {row['action']} | {row['status']} | {error.replace('|', '／')} |")
    print(f"\n模拟调用日志：{output}\n退出码：{result['exit_code']}")
    return result["exit_code"]
