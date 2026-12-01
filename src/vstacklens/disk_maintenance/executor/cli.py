"""Prepare editable plans and run rehearsals or explicitly enabled live records."""
from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import sys

from vstacklens.vsan_expansion.store.repository import read_json, write_json

from ..model import Approval, MODES, size
from ..planning import Plan, create_plan
from ..planning.plan import STEPS
from ..readers import Credentials, LiveReader
from ..readers.live import ReadError
from ..readers.probe import write_probe
from ..store import Repository
from .engine import Engine, TERMINAL
from .live_backend import LiveWriteBackend
from .preflight import run_preflight, with_estimates
from .scenarios import SCENARIOS, fixture

COMMANDS = {"plan", "probe", "preflight", "allow-vcenter", "execute", "undo", "exit-maintenance"}


def password(prompt="vCenter 密码 "):
    if sys.stdin.isatty():
        return getpass.getpass(prompt).lstrip("\ufeff")
    return sys.stdin.readline().rstrip("\r\n").lstrip("\ufeff")


def parser():
    result = argparse.ArgumentParser(prog="python -m vstacklens.disk_maintenance")
    result.add_argument("--data-dir", type=Path, help="模块记录目录，默认使用 LOCALAPPDATA")
    commands = result.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="读取环境并生成可填的方案文件")
    source = plan.add_mutually_exclusive_group(required=True)
    source.add_argument("--offline", choices=SCENARIOS)
    source.add_argument("--vcenter")
    plan.add_argument("--user")
    plan.add_argument("--cluster")
    plan.add_argument("--host", default="")
    plan.add_argument("--disk", default="")
    plan.add_argument("--output", type=Path, required=True)
    probe = commands.add_parser("probe", help="只读目标主机、磁盘、组件及缓存预检")
    for key in ("vcenter", "user", "cluster", "host", "disk"):
        probe.add_argument("--" + key, required=True)
    probe.add_argument("--output", type=Path, required=True)
    for entry in (probe, plan):
        entry.add_argument("--esxi", help="仅补读选中主机磁盘字段的显式直连地址")
        entry.add_argument("--esxi-user", help="直连用户名，密码另行从 stdin 读取")
    allow = commands.add_parser("allow-vcenter", help="保存手动核对的 vCenter 地址及实例 UUID")
    allow.add_argument("--vcenter", required=True)
    allow.add_argument("--instance-uuid", required=True)
    allow.add_argument("--yes", action="store_true")
    preflight = commands.add_parser("preflight", help="明确运行一轮两种迁移方式的资源检查")
    preflight.add_argument("--plan", type=Path, required=True)
    preflight.add_argument("--output", type=Path, required=True)
    preflight.add_argument("--yes", action="store_true")
    preflight.add_argument("--reason", default="")
    preflight.add_argument("--resume", action="store_true")
    execute = commands.add_parser("execute", help="开始或继续执行，真实模式需明确开启")
    source = execute.add_mutually_exclusive_group(required=True)
    source.add_argument("--plan", type=Path)
    source.add_argument("--record")
    execute.add_argument("--continue", dest="resume", action="store_true")
    execute.add_argument("--stop-after", type=int, choices=range(1, 12))
    execute.add_argument("--swap", action="store_true", help="确认人工换盘并读回当前库存")
    execute.add_argument("--new-disk", help="明确选定已核验的新盘 NAA")
    execute.add_argument("--clear-partitions", action="store_true", help="明确确认已展示的新盘分区")
    execute.add_argument("--confirm-nested", action="store_true", help="核对 HCL 兼容性或盘位缺项（嵌套虚拟盘通常读不到）")
    execute.add_argument("--locate-new", action="store_true", help="定位已核验新盘")
    execute.add_argument("--reconfirm", action="store_true", help="确认已审核的容量差异或人工移盘交接，填写工程师姓名与依据")
    execute.add_argument("--poll-seconds", type=float, default=None, help="等待观察间隔（秒）")
    for key in ("undo", "exit-maintenance"):
        entry = commands.add_parser(key)
        entry.add_argument("--record", required=True)
        entry.add_argument("--yes", action="store_true")
        if key == "undo":
            entry.add_argument("--list", action="store_true")
    for entry in (execute, preflight, commands.choices["undo"], commands.choices["exit-maintenance"]):
        entry.add_argument("--vcenter")
        entry.add_argument("--user")
        entry.add_argument("--by", default="", help="确认人，留空取自设置")
        entry.add_argument("--party", choices=("客户", "工程师"), default="工程师")
        entry.add_argument("--note", default="")
        if entry is not preflight:
            entry.add_argument("--live", action="store_true", help="显式开启同一核准 vCenter 的真实执行")
    return result


def _show(engine):
    r = engine.record
    print(f"记录 {r.id}   {r.status}   第 {r.step} 步 {STEPS.get(r.step, '')}")
    print(r.message)
    if engine.path:
        print(engine.path)
    progress = engine.progress()
    if progress["condition_review"]:
        print(progress["condition_review"])
    if progress["removal_review"]:
        print(progress["removal_review"])
    if progress["removal_action"]:
        print(progress["removal_action"])
    if progress["maintenance"] is True:
        mode = MODES.get(progress["maintenance_mode"], progress["maintenance_mode"] or "未读到")
        source = progress["maintenance_mode_source"]
        print(f"维护中 · 迁移方式 {mode}" + (f"（{source}）" if source else ""))
    if r.status in {"blocked", "failed", "read_failed", "uncertain"}:
        print(progress["actions"])
    if engine.real:
        print(f"真实执行 vCenter {r.plan.baseline.address} / {r.plan.baseline.instance_uuid}")
    if progress["repair"]:
        delay = progress["repair"]
        print(f"对象修复延迟剩余 {delay['remaining_seconds']} 秒")
        if delay["rebuild_possible"]:
            print("已超过修复延迟，vSAN 可能已开始重建。按本次同步状态观察")
    if progress["sync"]:
        print(f"重新同步 {progress['sync']['objects']} 个对象 / {size(progress['sync']['bytes'])}")
    if r.status == "awaiting_new_disk":
        print(json.dumps(progress["candidates"], ensure_ascii=False, indent=2))
    sources = sorted({f"{a.by}（{a.name_source}）" for a in [r.plan.migration_approval, *r.plan.preparation.values(),
        *r.plan.risks.values(), r.new_approval, r.swap, r.exit_approval, r.undo_approval, r.conditions_approval] if a.confirmed})
    if sources:
        print("确认人 " + "、".join(sources))
    if r.status == "read_failed":
        return 2
    if r.status in TERMINAL or r.status == "requested_stop":
        return 0
    return 1


def _progress_writer():
    last = None
    def display(record):
        nonlocal last
        if record.status != "running":
            return
        sync = record.last_read.sync if record.last_read else None
        objects = sync.objects if sync else None
        remaining = sync.bytes if sync else None
        task = next((row for row in reversed(record.calls) if row.get("status") == "sent" and row.get("task_id")), {})
        progress = task.get("task_progress")
        current = record.step, objects, remaining, task.get("task_id"), progress
        if current != last:
            last = current
            count = f"{objects} 个对象" if objects is not None else "对象数未读到"
            task_display = f" · Task {task['task_id']} · {f'{progress}%' if progress is not None else '进度未读到'}" if task else ""
            print(f"第 {record.step:02} 步 · 待同步 {count} / {size(remaining)}{task_display}", flush=True)
    return display


def _reader(args):
    if not args.user or not args.vcenter:
        raise ValueError("需要明确提供 --vcenter 和 --user")
    credentials = Credentials(args.vcenter, args.user, password())
    supplement = None
    if getattr(args, "esxi", None):
        if not args.host or not args.esxi_user:
            raise ValueError("显式直连补读需要 --host 和 --esxi-user")
        direct = Credentials(args.esxi, args.esxi_user, password("ESXi 补读密码 "))
        supplement = lambda host: direct if host.id == args.host else None
    return LiveReader(credentials, esxi_credentials=supplement)


def _plan(args, argparser):
    if args.offline:
        snapshot = fixture(args.offline)
    else:
        if not args.user or not args.cluster:
            argparser.error("vCenter 方案需要 --user 和 --cluster")
        reader = _reader(args)
        if args.host and args.disk:
            snapshot = reader.probe(args.cluster, args.host, args.disk)
        else:
            snapshot = reader.read(args.cluster)
    plan = create_plan(snapshot, host_id=args.host, disk_name=args.disk, scenario=args.offline)
    print(json.dumps(plan.preview(), ensure_ascii=False, indent=2))
    print(write_json(args.output, plan.model_dump(mode="json")))
    if args.host and args.disk:
        for row in plan.required_findings():
            print(f"{row.code} {row.label} · {row.title} · {row.current} · {row.remedy}")
    return 0


def main(argv=None):
    args_parser = parser()
    args = args_parser.parse_args([v.lstrip("\ufeff") for v in (sys.argv[1:] if argv is None else argv)])
    try:
        if args.command == "plan":
            return _plan(args, args_parser)
        if args.command == "probe":
            snapshot = _reader(args).probe(args.cluster, args.host, args.disk)
            for path in write_probe(args.output, snapshot, args.host, args.disk):
                print(path)
            return 0
        repo = Repository(args.data_dir)
        if args.command == "allow-vcenter":
            if not args.yes:
                raise ValueError("核对地址与 instanceUuid 后请明确确认 --yes")
            print(repo.save_settings(repo.operator, [*repo.allowed_vcenters, (args.vcenter, args.instance_uuid)]))
            return 0
        approval = Approval(confirmed=True, by=args.by, party=args.party, note=args.note)
        if args.command == "preflight":
            if not args.yes:
                raise ValueError("主动资源检查需要操作员明确确认 --yes")
            plan = Plan.model_validate(read_json(args.plan))
            result = run_preflight(LiveWriteBackend(repo, _reader(args), plan), approval, reason=args.reason,
                                   resume=args.resume, update=lambda row: print(
                                       f"预检轮次 {row.id} · {row.message or row.state}", flush=True))
            if result.state in {"completed", "external_results"}:
                print(write_json(args.output, with_estimates(plan, result).model_dump(mode="json")))
                return 0
            return 1
        poll = getattr(args, "poll_seconds", None)
        options = dict(poll_seconds=poll if poll is not None else (2.0 if args.live else 0.1),
                       on_update=_progress_writer())
        if args.command == "execute" and args.plan:
            if args.resume or args.swap or args.new_disk or args.reconfirm:
                raise ValueError("换盘、新盘确认或重新确认需要已有记录")
            plan = Plan.model_validate(read_json(args.plan))
            backend = LiveWriteBackend(repo, _reader(args), plan) if args.live else None
            engine = Engine.start(repo, plan, live_backend=backend, **options)
            print(f"记录 {engine.record.id}", flush=True)
        else:
            record = repo.load_run(args.record)
            if record.plan.baseline.origin == "live" and not args.live:
                raise PermissionError("已有真实记录必须显式加 --live")
            if args.live and record.plan.baseline.origin != "live":
                raise PermissionError("离线记录不能切换为真实执行")
            backend = LiveWriteBackend(repo, _reader(args), record.plan) if args.live else None
            engine = Engine.load(repo, args.record, live_backend=backend, **options)
        if args.command == "execute":
            if args.record and not args.resume:
                raise ValueError("已有记录须使用 --continue")
            if args.clear_partitions or args.confirm_nested or args.locate_new:
                if not args.new_disk:
                    raise ValueError("分区、嵌套盘及定位确认必须明确指定 --new-disk")
            if args.swap and engine.confirm_swap(approval).status != "ready":
                return _show(engine)
            if args.new_disk:
                r = engine.confirm_new(args.new_disk, approval, clear=args.clear_partitions,
                                       nested=args.confirm_nested, locate=args.locate_new)
                if r.status != "ready":
                    return _show(engine)
            if args.reconfirm and engine.reconfirm(approval).status != "paused":
                return _show(engine)
            engine.execute(stop_after=args.stop_after)
        elif args.command == "undo":
            if args.list:
                print(engine.undo_summary())
                return 0
            if not args.yes:
                raise ValueError("请先查看撤销清单，再用 --yes 明确确认")
            engine.undo(approval)
        else:
            if not args.yes:
                raise ValueError("退出维护需要单独确认 --yes")
            engine.exit_maintenance(approval)
        return _show(engine)
    except KeyboardInterrupt:
        print("已中断，继续时会从保存的任务回执读回", file=sys.stderr)
        return 1
    except ReadError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError, PermissionError, NotImplementedError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
