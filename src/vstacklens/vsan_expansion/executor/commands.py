"""Credential-free plans and recoverable CLI control; no SDK calls here."""
from __future__ import annotations

from copy import deepcopy
import getpass
import os
from pathlib import Path
from uuid import uuid4

from ..checks import cluster_checks, host_checks
from ..model import Snapshot, clean, digest, now, totals
from ..read_status import EXECUTION_EVIDENCE, READ_FAILED, ReadFailure, critical_read_failures, note_auxiliary_failures, require_read
from ..planning import build_plan, manual_steps, network_template, validate_plan
from ..planning.preparation import (REQUIRED, RECOMMENDED, PARTIES, manual_fingerprint, automatic_state, checklist, address_table, fqdn, dns_hint)
from ..readers.live import Credentials, LiveReader, resolve_local, endpoint
from ..store import Repository
from ..store.repository import read_json, write_json
from .engine import ExecutionEngine
from .fingerprints import FINGERPRINT_VERSION, configuration_fingerprint, matches_configuration, stable_value
from .insurance import require_allowed
from .operations import MaintenanceExitNotReady
from .recovery import undo_started, forward_block_reason, undo_resume_hint


def credentials(address, username):
    vc = os.environ.get("VSX_VC_PWD") or getpass.getpass("vCenter 密码：")
    esx = os.environ.get("VSX_ESX_PWD") or getpass.getpass("新主机 root 密码：")
    return Credentials(address, username, vc), esx


def findings_for(snapshot, plan):
    findings = [*cluster_checks(snapshot), *host_checks(snapshot, network_template(snapshot, plan.get("template_host", ""))), *validate_plan(snapshot, plan)]
    return note_auxiliary_failures(snapshot, findings)


def risk_signature(finding):
    if finding.code in ("H-10", "C-04", "C-09"):
        return finding.fingerprint
    evidence = {k: {"status": v.get("status"), "value": stable_value(v.get("value")), "error": v.get("error")} for k, v in finding.evidence.items()}
    return digest([finding.code, finding.grade, finding.unavailable, evidence])


def print_checks(findings):
    counts = totals(findings)
    summary = " / ".join(f"{label} {count} 项" for label, count in counts.items() if count)
    if summary:
        print("预检：" + summary)
    for item in findings:
        if item.grade != "pass" or item.unavailable:
            print(f"[{item.label}] {item.code} {item.title}：{item.current}\n  处理：{item.remedy}")


def confirmation_document(document, snapshot, plan, operator=""):
    require_read(snapshot)
    findings = findings_for(snapshot,plan)
    previous = {row["code"]:row for row in document.get("required_confirmations", [])}
    rows = []
    def add(code,description,signature,**extra):
        old = previous.get(code,{})
        same = old.get("risk_signature") == signature
        row = {"code":code,"description":description,"confirmed":False,"operator":"","note":"","at":"","risk_signature":signature,**extra}
        if same:
            row.update({k:deepcopy(old[k]) for k in ("confirmed","operator","note","at","confirmation_party") if k in old})
        rows.append(row)
    for finding in findings:
        if finding.grade == "confirm": add(finding.code,finding.title+"："+finding.current,risk_signature(finding),tier=REQUIRED)
    tasks = manual_steps(snapshot,plan,findings)
    for task in tasks:
        if task["stage"] == "before":
            add("MANUAL/"+task["id"],task["action"]+"："+task["how"],digest(task),tier=task.get("tier",REQUIRED),confirmation_party="")
    if plan.get("certificate_thumbprint"):
        add("CERTIFICATE","确认新主机证书指纹："+plan["certificate_thumbprint"],digest(plan["certificate_thumbprint"]),tier=REQUIRED)
    indexed = {row["code"]:row for row in rows}
    states = {}
    for task in tasks:
        row = indexed.get("MANUAL/"+task["id"],{})
        human = task["verification"].startswith("manual:") or task["verification"] == "address_probe"
        who = str(row.get("operator") or "").strip() or operator
        if human and row.get("confirmed") is True and row.get("confirmation_party") in PARTIES and who and row.get("risk_signature") == digest(task):
            row["at"] = row.get("at") or now()
            states[task["id"]] = {"status":"manual","label":"无法自动核实，已人工确认","confirmation_party":row["confirmation_party"],"operator":who,"at":row["at"],"note":row.get("note", ""),"fingerprint":manual_fingerprint(snapshot,task,findings)}
    document.update(required_confirmations=rows,manual_steps=tasks,address_plan=address_table(snapshot,plan),
                    preparation_checklist=checklist(snapshot,plan,findings,states),confirmations={},manual_states=states)
    document["instructions"] = "填写 plan.base 主机名、域名和 plan.network.vmks 地址后，用 plan --refresh-confirmations <plan.json> --output <plan.json> 刷新清单。逐项核对后设置 confirmed=true。operator 留空时取设置里的操作人。人工项仍须填写 confirmation_party=客户或工程师。建议项未确认可以继续。规划改变后须重新确认。"
    return findings


def refresh_plan_confirmations(args, operator=""):
    document = read_json(args.refresh_confirmations)
    if document.get("kind") != "execution-plan": raise ValueError("仅支持 plan 命令生成的 execution-plan 文件")
    snapshot,plan = Snapshot.from_dict(document["snapshot"]),document["plan"]
    require_read(snapshot)
    if plan.get("target",{}).get("id") != snapshot.get("cluster.identity",{}).get("id") or plan.get("new_host") != snapshot.origin.get("new_host"):
        raise PermissionError("刷新确认清单不能改变集群或新主机管理地址；请重新生成方案")
    # Local DNS is advisory. Never contact VMware, and never approve a row here.
    if fqdn(plan):
        try:
            address = endpoint(plan["new_host"])
            snapshot.put("new.dns_resolution",{**resolve_local(fqdn(plan),address),"hostname":fqdn(plan),"address":address},"按已填规划值作本机正反向解析，仅作提示")
        except (OSError,ValueError) as exc:
            snapshot.put("new.dns_resolution",{"hostname":fqdn(plan),"address":plan["new_host"],"consistent":False,"message":str(exc)},"规划 DNS 解析提示")
    findings = confirmation_document(document, snapshot, plan, operator)
    document["snapshot"] = snapshot.to_dict()
    # Keep the original environmental baseline for execute's fresh-read guard.
    write_json(args.output,document)
    print_checks(findings)
    print(dns_hint(snapshot,plan))
    print("确认清单已按当前地址规划刷新；变化项已撤回确认："+str(Path(args.output).resolve()))
    return 1 if any(f.grade == "block" for f in findings) else 0


def generate_plan(args, *, repository=None, reader_factory=LiveReader):
    repository = repository or Repository()
    if getattr(args, "refresh_confirmations", None):
        return refresh_plan_confirmations(args, repository.operator)
    if any(not getattr(args,key,None) for key in ("vcenter","user","cluster","new_host")):
        raise ValueError("生成方案需要 --vcenter、--user、--cluster、--new-host；刷新已填方案请用 --refresh-confirmations")
    vc, root_password = credentials(args.vcenter, args.user)
    reader = reader_factory(vc, timeout=repository.read_timeout)
    snapshot = reader.read(args.cluster, args.new_host, root_password)
    require_read(snapshot, EXECUTION_EVIDENCE)
    plan = build_plan(snapshot)
    if hasattr(reader,"resolve_planned_dns"):
        reader.resolve_planned_dns(snapshot,plan)
    if snapshot.get("new.ownership", {}).get("owner") == "none":
        from ..readers.certificates import read_certificate_fingerprint
        certificate = read_certificate_fingerprint(args.new_host, repository.read_timeout)
        plan["certificate_thumbprint"] = certificate["sha1"]
        plan["certificate_evidence"] = certificate
    document = {"schema_version": 1, "kind": "execution-plan", "id": plan["id"], "created_at": now(), "plan": plan, "snapshot": snapshot.to_dict(),
                "baseline": snapshot.to_dict(), "baseline_fingerprint": configuration_fingerprint(snapshot),
                "fingerprint_version": FINGERPRINT_VERSION, "confirmations": {}, "manual_states": {},
                "required_confirmations": []}
    findings = confirmation_document(document,snapshot,plan)
    write_json(args.output, document)
    print_checks(findings)
    print(dns_hint(snapshot, plan))
    print("方案已保存：" + str(Path(args.output).resolve()))
    return 1 if any(f.grade == "block" for f in findings) else 0


def approvals(document, snapshot, plan, *, repository=None):
    require_read(snapshot, EXECUTION_EVIDENCE)
    rows = {r["code"]: r for r in document.get("required_confirmations", [])}
    findings = findings_for(snapshot, plan)
    print_checks(findings)
    if any(f.grade == "block" for f in findings):
        raise PermissionError("预检或规划仍有阻断，未开始执行")
    confirmations = {}
    manual_states = {}
    default_operator = (repository or Repository()).operator
    operators = []
    used_default = False

    def record_operator(row):
        nonlocal used_default
        who = str(row.get("operator") or "").strip()
        if not who:
            who = default_operator
            used_default = True
        operators.append(who)
        return who

    for finding in findings:
        if finding.grade == "confirm":
            row = rows.get(finding.code, {})
            if row.get("confirmed") is not True or row.get("risk_signature") != risk_signature(finding):
                raise PermissionError(f"{finding.code} 尚未明确确认或现状已变化；请运行 plan --refresh-confirmations <plan.json> --output <plan.json>，再核对并确认")
            confirmations[finding.code] = {"fingerprint": finding.fingerprint, "operator": record_operator(row), "note": row.get("note", ""), "at": now()}
    for task in manual_steps(snapshot, plan, findings):
        if task["stage"] != "before":
            continue
        row = rows.get("MANUAL/" + task["id"], {})
        automatic = automatic_state(snapshot,plan,task,findings)
        if automatic:
            manual_states[task["id"]] = automatic
            continue
        valid = row.get("confirmed") is True and row.get("confirmation_party") in PARTIES and row.get("risk_signature") == digest(task)
        if task.get("tier") == RECOMMENDED and not valid:
            print("未确认（建议项）："+task["action"])
            continue
        if task["verification"].startswith("manual:") or task["verification"] == "address_probe":
            if not valid:
                raise PermissionError(f"必须确认项未确认或规划已变化：{task['action']}。填写确认方并显式确认。地址改动后先用 plan --refresh-confirmations 刷新清单。")
            manual_states[task["id"]] = {"status": "manual", "confirmation_party":row["confirmation_party"],"operator": record_operator(row), "at": row.get("at") or now(),"note":row.get("note", ""), "label": "无法自动核实，已人工确认","fingerprint":manual_fingerprint(snapshot,task,findings)}
        else:
            # Deterministic blockers must disappear on a real re-read; a Boolean
            # in the file cannot make a disk clean or a host unlocked.
            raise PermissionError("需要先完成并重新读取人工处理项：" + task["action"])
    if plan.get("certificate_thumbprint"):
        row = rows.get("CERTIFICATE", {})
        if row.get("confirmed") is not True or row.get("risk_signature") != digest(plan["certificate_thumbprint"]):
            raise PermissionError("新主机证书尚未明确确认")
        record_operator(row)
    if used_default:
        print(f"确认人：{default_operator}（取自设置）")
    return confirmations, manual_states, operators[0] if operators else default_operator


def _show_progress(event):
    step = event.get("step", "")
    print(f"第 {step} 步 / {event.get('substep', '')}：{event.get('action', '')}", flush=True)
    backend = event.get("backend") or {}
    entry = backend.get("entry") or backend
    method = entry.get("method") or event.get("method")
    if method:
        target = entry.get("target") or event.get("target") or {}
        print(f"  {method} / {target.get('name') or target.get('address') or '新主机'} / {entry.get('status', '')}", flush=True)
    error = event.get("error") or entry.get("error")
    if error:
        print("  错误：" + (str(error.get("raw")) + "；" + str(error.get("explanation")) if isinstance(error, dict) else str(error)), flush=True)
        if isinstance(error, dict):
            print_changes(error.get("changes", []))
            for change in error.get("differences", []):
                print(f"  差异 {change['path']}：当前 {change['current']}；记录改后 {change['recorded_after']}", flush=True)
    for ping in event.get("pings", []):
        print("  " + ping, flush=True)
    if event.get("action") == "最终检查摘要":
        rows = event.get("findings", [])
        pending = event.get("pending", [])
        print(f"  最终检查：阻断 {sum(f['grade']=='block' for f in rows)} 项，需确认 {sum(f['grade']=='confirm' for f in rows)} 项（尚待确认 {sum(f['grade']=='confirm' for f in pending)} 项）", flush=True)
        for row in rows:
            if row["grade"] != "pass" or row.get("unavailable"):
                print(f"  [{row.get('label', row['grade'])}] {row['code']} {row['title']}：{row['current']}", flush=True)
    if event.get("summary"):
        summary = event["summary"]
        print(f"  健康复测：{summary['conclusion']}；阻断 {summary['block']} 项，需确认 {summary['confirm']} 项；成员 {summary['member']}，磁盘组核实 {summary['groups_ok']}，网络分区 {summary['partitioned']}", flush=True)
        for row in summary["risks"]:
            print(f"  [{row.get('status')}] {row.get('name') or row.get('id')}：{row.get('details') or ''}", flush=True)


def print_changes(changes):
    for row in changes:
        objects = "（涉及 " + "、".join(row["objects"]) + "）" if row.get("objects") else ""
        print(f"  变化 {row['path']}：{row['before']} → {row['after']}{objects}", flush=True)


def requested_stop_hint(result, record_id):
    prefix = f"已按要求在第 {result['paused_after']} 步后暂停。"
    if result["status"] == "waiting_exit":
        return prefix + f"已入集群，不支持一键撤销；用 exit-maintenance --record {record_id} 单独确认退出维护模式。退出码 0 表示正常等待。"
    if result["paused_after"] >= 11 or result.get("host_state", {}).get("in_cluster"):
        return prefix + f"用 execute --record {record_id} --continue 继续；已入集群，不支持一键撤销。"
    return prefix + f"用 execute --record {record_id} --continue 继续，或用 undo --record {record_id} --list 审阅清单后加 --yes 撤销。"


def _baseline_mismatch(baseline, current):
    rows = []
    for key, label in (("hostname", "主机名"), ("domain", "域名")):
        before, after = (s.get("new.base", {}).get(key) for s in (baseline, current))
        if before != after:
            sources = ["、".join(s.evidence(["new.base"])["new.base"]["sources"]) for s in (baseline, current)]
            rows.append(f"{label}期望 {before!r}（方案基线，{sources[0]}），当前 {after!r}（本次读取，{sources[1]}）")
    message = "真实现状与方案基线不一致。没有开始写操作。"
    if rows:
        return message + "\n" + "\n".join(rows) + "\n请先在 ESXi 核对实际主机名。人工更正后重新读取，或重建并重新确认方案。"
    return message + "请重新生成方案。"


def confirm_pending_cli(engine):
    """Each risk needs a fresh, explicit answer; no real confirm-all option."""
    def ask(prompt):
        try:
            return input(prompt).strip().lstrip("\ufeff").strip()
        except (EOFError, OSError):
            return ""
    error = engine.error or {}
    if error.get("raw") in ("PlanOrStateChanged", "StageRecheckBlocked") or (
        error.get("raw") == READ_FAILED and error.get("scope") == "reconfirmation"
    ):
        engine.prepare_reconfirmation()
        if engine.status == "blocked":
            print_checks([f for f in engine.final_findings if f.grade == "block"])
            print("处理阻断项后，用 execute --record <本记录号> --continue 再次重新核查。")
        if engine.status != "waiting_confirmation":
            return
    if engine.reconfirmation and not engine.reconfirmation.get("approved", True):
        print("重新核查完成，请核对当前规划和已完成变更。")
        print_changes(engine.state_changes())
        if ask("确已重新核对当前方案，输入“确认”：") != "确认":
            return
        who = ask("确认人：")
        if not who:
            raise PermissionError("必须填写确认人")
        engine.reconfirm(operator=who, prepared=True)
    elif engine.current_step in (10, 13) or (engine.error or {}).get("raw") == "ReconfirmationRequired":
        engine.recheck_final()
        if engine.error and engine.error.get("raw") == "PlanOrStateChanged":
            print(engine.error["explanation"])
            return
    for finding in list(engine.final_findings):
        if engine.status != "waiting_confirmation":
            break
        if finding.grade != "confirm" or not engine._pending([finding]):
            continue
        current = finding.current
        for key in engine.snapshot.get("cluster.host_ids", []):
            name = engine.snapshot.get(f"host.{key}.identity", {}).get("name") or engine.snapshot.get(f"host.{key}.identity", {}).get("address")
            if name:
                current = current.replace(key, name)
        label = "未能检查，需确认" if finding.unavailable else "需确认"
        print(f"[{label}] {finding.code} {finding.title}\n现状：{current}\n要求：{finding.requirement}\n影响：{finding.impact}\n处理：{finding.remedy}")
        if ask("仅本项确认继续，输入“确认”：") != "确认":
            break
        who, note = ask("确认人："), ask("备注（可空）：")
        if not who:
            raise PermissionError("每条确认必须填写确认人")
        engine.confirm_final(finding.code, True, note, operator=who)


def real_command(args, *, repository=None, reader_factory=LiveReader, backend_factory=None):
    repository = repository or Repository()
    if backend_factory is None:
        from .live_backend import LiveBackend
        backend_factory = LiveBackend
    record_id = args.record if getattr(args, "record", None) else uuid4().hex
    document = None
    report = None
    if getattr(args, "plan", None):
        document = read_json(args.plan)
        if document.get("kind") != "execution-plan":
            raise ValueError("真实命令行执行需要 plan 子命令生成的 execution-plan 文件")
        baseline = Snapshot.from_dict(document["snapshot"])
        plan = document["plan"]
    else:
        report = repository.load_execution_state(record_id)
        if report.get("mode") != "live" or report.get("simulation") is not False:
            raise PermissionError("模拟记录不能用于真实执行")
        if args.command in ("execute", "exit-maintenance") and undo_started(report):
            raise PermissionError(forward_block_reason(record_id))
        if args.command == "exit-maintenance" and report["status"] != "waiting_exit":
            raise MaintenanceExitNotReady()
        baseline = Snapshot.from_dict(report["snapshot"])
        plan = report["plan"]
    require_allowed(baseline, repository.allowed_vcenters)
    vc, root_password = credentials(baseline.origin["vcenter"], baseline.origin["username"])
    reader = reader_factory(vc, timeout=repository.read_timeout)
    current = reader.read(plan["target"]["id"], plan["new_host"], root_password)
    if document and hasattr(reader,"resolve_planned_dns"):
        if not critical_read_failures(current):
            reader.resolve_planned_dns(current,plan)
    try:
        require_read(current, EXECUTION_EVIDENCE)
    except ReadFailure as exc:
        print(exc)
        repository.record(record_id, "读取未完成，停止执行", exc.to_error())
        return 2
    require_allowed(current, repository.allowed_vcenters)
    repository.record(record_id, "命令行执行入口", {"command": args.command, "vcenter": current.origin.get("vcenter"), "cluster": plan.get("target", {}).get("name"), "new_host": plan.get("new_host"), "plan_fingerprint": digest(plan)})
    print(f"执行记录：{record_id}\n路径：{repository.root / 'records' / (record_id + '.json')}\n恢复状态：{repository.root / 'executions' / (record_id + '.json')}", flush=True)
    backend = None
    engine = None
    try:
        if document:
            version = document.get("fingerprint_version", 2)
            if not matches_configuration(current, document.get("baseline_fingerprint"), baseline, version=version):
                raise PermissionError(clean(_baseline_mismatch(baseline, current), (vc.password, root_password)))
            confirmed, manual_states, operator = approvals(document, current, plan, repository=repository)
            if plan.get("certificate_thumbprint"):
                from ..readers.certificates import read_certificate_fingerprint
                if read_certificate_fingerprint(plan["new_host"], repository.read_timeout)["sha1"] != plan["certificate_thumbprint"]:
                    raise PermissionError("新主机证书指纹已变化，必须重新生成方案并确认")
        backend = backend_factory(vc, current, plan, registry=repository.allowed_vcenters, reader=reader, new_password=root_password, timeouts=repository.task_timeouts)
        def checkpoint(event):
            if engine is not None:
                repository.save_execution_state(record_id, engine.report())
            _show_progress(event)  # Completion must be durable before visible output.
        if document:
            engine = ExecutionEngine(current, plan, operator=operator, confirmations=confirmed, manual_states=manual_states,
                                     backend=backend, allowed_vcenters=repository.allowed_vcenters, event_callback=checkpoint)
            engine.stop_after = args.stop_after
            engine.run()
        else:
            engine = ExecutionEngine.restore(report, backend=backend, allowed_vcenters=repository.allowed_vcenters, event_callback=checkpoint)
            if args.command == "execute":
                engine.stop_after = args.stop_after
                if args.retry:
                    engine.retry()
                elif args.continue_execution:
                    error = engine.error or {}
                    if (engine.status == "waiting_confirmation" or error.get("raw") == "StageRecheckBlocked"
                            or error.get("raw") == READ_FAILED and error.get("scope") == "reconfirmation"):
                        confirm_pending_cli(engine)
                    elif engine.status == "paused":
                        engine.resume(full_read=True)
                        if engine.status == "waiting_confirmation" and (engine.reconfirmation or {}).get("approved"):
                            confirm_pending_cli(engine)
                        elif engine.status == "blocked":
                            print_checks([f for f in engine.final_findings if f.grade == "block"])
                    else:
                        engine.manual_continue()
                else:
                    raise ValueError("恢复执行需要 --retry 或 --continue")
            elif args.command == "exit-maintenance":
                engine.exit_maintenance(confirm=True)
            elif args.command == "undo":
                rows = engine.rollback_plan()
                for row in rows:
                    print(f"[{row.get('undo_status','待撤销')}] {row['action']} / {row['risk']}")
                if args.yes:
                    engine.rollback(confirm=True)
                elif not args.list:
                    raise ValueError("请用 --list 查看，或明确 --yes 执行已审阅的撤销清单")
        result = engine.report()
        result["record_id"] = record_id
        repository.save_execution_state(record_id, result)
        repository.record(record_id, "真实执行检查点", {"state": result["status"], "step": result["current_step"], "error": result.get("error")})
        progress = result.get("undo_progress", {})
        if progress.get("started") and result["status"] != "rolled_back":
            print(f"结果：{progress['label']}；{progress['summary']}\n执行记录：{record_id}\n路径：{repository.root / 'records' / (record_id + '.json')}")
            if (result.get("error") or {}).get("hostname_verification"):
                print(result["error"]["explanation"])
            print(undo_resume_hint(record_id))
        else:
            status = "读取失败" if (result.get("error") or {}).get("raw") == READ_FAILED else {
                "waiting_confirmation": "等待人工确认（waiting_confirmation）",
                "waiting_manual": "等待人工步骤（waiting_manual）",
                "waiting_exit": "等待单独退出维护模式（waiting_exit）",
            }.get(result["status"], result["status"])
            print(f"结果：{status}，第 {result['current_step']} 步\n执行记录：{record_id}\n路径：{repository.root / 'records' / (record_id + '.json')}")
        if (result.get("error") or {}).get("raw") == READ_FAILED:
            return 2
        if not undo_started(result) and result.get("pause_reason") == "requested_stop" and result["status"] in ("paused", "waiting_exit"):
            print(requested_stop_hint(result, record_id))
            return 0
        if getattr(args, "list", False):
            return 0
        if result["status"] == "waiting_exit":
            print(f"第 13 步已完成。用 exit-maintenance --record {record_id} 单独确认退出维护模式。退出码 0 表示正常等待。")
            return 0
        if result["status"] in ("waiting_confirmation", "waiting_manual"):
            error = result.get("error") or {}
            print(error.get("explanation") or ("请先完成并核实本步人工操作。" if result["status"] == "waiting_manual" else "当前步骤仍需人工核对。"))
            for finding in engine._pending(engine.final_findings):
                if finding.grade == "confirm":
                    print(f"  {finding.code} {finding.title}：{finding.current}")
            print(f"下一步用 execute --record {record_id} --continue。退出码 1 表示当前流程在等待人工处理。")
        return 0 if result["status"] in ("completed", "rolled_back") else 1
    except Exception as exc:
        message = clean(str(exc), (vc.password, root_password))
        repository.record(record_id, "命令行执行停止", {"error_type": type(exc).__name__, "message": message, "state": engine.status if engine else "尚未开始写调用"})
        if engine is not None:
            repository.save_execution_state(record_id, engine.report())
        print(f"执行已停止；记录：{record_id}\n路径：{repository.root / 'records' / (record_id + '.json')}", flush=True)
        raise
    finally:
        if backend is not None and hasattr(backend, "close"):
            backend.close()
