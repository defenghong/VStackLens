"""Independent GUI and password-from-stdin precheck entry point."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from uuid import uuid4

from .checks import cluster_checks, host_checks
from .executor.operations import MaintenanceExitNotReady
from .fixtures import SCENARIOS, example_plan, load_scene
from .model import Snapshot, totals
from .read_status import EXECUTION_EVIDENCE, ReadFailure, note_auxiliary_failures, require_read
from .planning import build_plan, network_template, validate_plan
from .store import Repository
from .store.repository import read_json, write_json


def precheck(args) -> int:
    plan_document = read_json(args.plan) if args.plan else None
    if args.offline:
        snapshot = load_scene(args.offline)
    elif args.archive:
        snapshot = Snapshot.from_dict(read_json(args.archive))
        snapshot.origin = {**snapshot.origin, "mode": "archive", "archive": str(Path(args.archive).resolve())}
    elif args.vcenter:
        if not args.user or not args.cluster or not args.new_host:
            raise ValueError("真实读取需要 --vcenter、--user、--cluster 和 --new-host")
        from .readers.live import LiveReader
        from .executor.commands import credentials
        connection, root_password = credentials(args.vcenter, args.user)
        reader = LiveReader(connection)
        snapshot = reader.read(args.cluster, args.new_host, root_password)
        del root_password, reader, connection
    elif plan_document:
        snapshot = Snapshot.from_dict(plan_document["snapshot"])
        snapshot.origin = {**snapshot.origin, "mode": "archive"}
    else:
        raise ValueError("请选择真实连接、--offline、--archive 或包含基线的 --plan")
    failure = None
    try:
        require_read(snapshot, EXECUTION_EVIDENCE if snapshot.origin.get("mode") == "live" else ())
    except ReadFailure as exc:
        failure = exc
    plan = {}
    if plan_document and failure is None:
        plan = plan_document.get("plan", plan_document)
        target = snapshot.get("cluster.identity", {}).get("id")
        if plan.get("target", {}).get("id") != target:
            raise ValueError("方案目标与读取的集群身份不一致")
        if plan.get("new_host") != snapshot.origin.get("new_host"):
            raise ValueError("方案的新主机与读取目标不一致")
        if plan_document.get("snapshot"):
            saved_vc = Snapshot.from_dict(plan_document["snapshot"]).get("vc.about", {}).get("instance_uuid")
            if saved_vc != snapshot.get("vc.about", {}).get("instance_uuid"):
                raise ValueError("方案的 vCenter 身份与读取目标不一致")
    elif failure is None:
        plan = example_plan(snapshot) if args.offline else build_plan(snapshot)
    if args.save_archive:
        write_json(args.save_archive, snapshot.to_dict())
    findings = [] if failure else [*cluster_checks(snapshot), *host_checks(snapshot, network_template(snapshot, plan.get("template_host", ""))), *validate_plan(snapshot, plan)]
    findings = note_auxiliary_failures(snapshot, findings) if not failure else findings
    code = 2 if failure else 1 if any(f.grade == "block" for f in findings) else 0
    result = {"schema_version": 1, "mode": snapshot.origin.get("mode"), "scenario": snapshot.origin.get("scenario"), "counts": totals(findings),
              "exit_code": code, "findings": [f.to_dict() for f in findings], "read_failures": snapshot.failures,
              "expected_block_codes": snapshot.origin.get("expected_block_codes", []),
              "expected_confirm_codes": snapshot.origin.get("expected_confirm_codes", []),
              "expected_unavailable_codes": snapshot.origin.get("expected_unavailable_codes", [])}
    if failure:
        result["error"] = failure.to_error()
    output = Repository().root / "results" / f"precheck-{uuid4().hex}.json"
    write_json(output, result)
    print("# vSAN 扩容只读预检")
    if failure:
        print(f"\n{failure}\n\nJSON 结果：{output}\n退出码：{code}")
        return code
    print(f"\n模式：{snapshot.origin.get('mode')}；分级：{json.dumps(result['counts'], ensure_ascii=False)}\n")
    print("| 编号 | 检查项 | 分级 | 现状 | 要求 |\n|---|---|---|---|---|")
    for finding in findings:
        def cell(value):
            return str(value).replace("|", "／").replace("\n", "；")
        print("| " + " | ".join(map(cell, (finding.code, finding.title, finding.label, finding.current, finding.requirement))) + " |")
    print(f"\nJSON 结果：{output}\n退出码：{code}")
    return code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="vSAN OSA 新增节点第 1 批：只读预检与规划")
    commands = parser.add_subparsers(dest="command")
    parser.add_argument("--offline", choices=list(SCENARIOS))
    parser.add_argument("--archive", help="存档回放")
    parser.add_argument("--plan", help="打开已保存方案")
    cli = commands.add_parser("precheck", help="命令行只读预检，不执行 ping")
    for name in ("vcenter", "user", "cluster", "new-host", "save-archive", "archive", "plan"):
        cli.add_argument("--" + name)
    cli.add_argument("--offline", choices=list(SCENARIOS))
    simulation = commands.add_parser("simulate", help="只在内存模拟中执行，不连接环境")
    for name in ("offline", "archive", "fault", "output"):
        simulation.add_argument("--" + name)
    simulation.add_argument("--confirm-all", action="store_true")
    simulation.add_argument("--exit-maintenance", action="store_true")
    simulation.add_argument("--vmk-ip", action="append", help="仅模拟：规划键=IP，可重复；不改变预检分级")
    simulation.add_argument("--hostname", help="仅修改本次模拟方案的规划主机名，例如 esxi04")
    readonly_plan = commands.add_parser("plan", help="只读生成待核对的真实执行方案")
    for name in ("vcenter", "user", "cluster", "new-host"):
        readonly_plan.add_argument("--" + name)
    readonly_plan.add_argument("--output",required=True)
    readonly_plan.add_argument("--refresh-confirmations",metavar="PLAN_JSON",help="按已填地址刷新确认清单；变化项须重新确认，不连接 VMware")
    execute = commands.add_parser("execute", help="真实执行，必须通过允许目标清单")
    source = execute.add_mutually_exclusive_group(required=True)
    source.add_argument("--plan")
    source.add_argument("--record")
    action = execute.add_mutually_exclusive_group()
    action.add_argument("--retry", action="store_true")
    action.add_argument("--continue", action="store_true", dest="continue_execution")
    execute.add_argument("--stop-after", type=int, choices=range(1, 14))
    exit_maintenance = commands.add_parser("exit-maintenance", help="单独确认退出维护模式并验收")
    exit_maintenance.add_argument("--record", required=True)
    undo = commands.add_parser("undo", help="查看或执行已批准范围的撤销清单")
    undo.add_argument("--record", required=True)
    undo_action = undo.add_mutually_exclusive_group(required=True)
    undo_action.add_argument("--list", action="store_true")
    undo_action.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "precheck":
            return precheck(args)
        if args.command == "simulate":
            from .executor.cli import simulate
            return simulate(args)
        if args.command == "plan":
            from .executor.commands import generate_plan
            return generate_plan(args)
        if args.command in ("execute", "exit-maintenance", "undo"):
            from .executor.commands import real_command
            return real_command(args)
        from .controller import Controller
        from .ui.window import launch
        controller = Controller()
        if args.archive:
            snapshot = Snapshot.from_dict(read_json(args.archive))
            snapshot.origin = {**snapshot.origin, "mode": "archive", "archive": str(Path(args.archive).resolve())}
            controller.load(snapshot)
        if args.plan:
            controller.open_plan(args.plan)
        return launch(controller=controller, offline=args.offline)
    except ReadFailure as exc:
        print(exc, file=sys.stderr)
        return 2
    except MaintenanceExitNotReady as exc:
        print(f"状态不允许：{exc}", file=sys.stderr)
        return 1
    except PermissionError as exc:
        print(f"执行已拒绝：{exc}", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        from .executor.operations import OperationError
        if not isinstance(exc, OperationError):
            raise
        print(f"执行已停止：{exc.raw}；{exc.explanation}", file=sys.stderr)
        return 2 if any(word in exc.raw.lower() for word in ("connection", "invalidlogin", "notauthenticated", "socket", "timeout")) else 1
    except (ValueError, OSError, KeyError) as exc:
        print(f"读取／文件处理失败：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
