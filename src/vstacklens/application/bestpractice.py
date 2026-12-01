"""Run a fresh best-practice inspection without adding standard history."""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime
import json
from pathlib import Path
import sqlite3
import tempfile

import yaml

from vstacklens import __version__
from vstacklens.application.artifact_publish import staged_report
from vstacklens.application.artifact_safety import ensure_artifacts_safe, redact_credentials, redact_record_credentials
from vstacklens.application.collection_settings import CollectionSettings
from vstacklens.application.connection_probe import normalize_vcenter_address
from vstacklens.application.desktop_deliveries import write_delivery
from vstacklens.application.report_names import archive_address, environment_display_name, output_names, report_environment, report_name, safe_name
from vstacklens.collection import tls_policy
from vstacklens.collection.bestpractice_inventory import BestPracticeScopeError
from vstacklens.collection.planner import CollectionPlanner
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
from vstacklens.core.context import RunContext
from vstacklens.core.ids import new_id
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.resources import project_resource_path
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.plugins import PluginRegistry
from vstacklens.rules.plugins.bestpractice import BestPracticePlugin, ORDER, summarize_status
from vstacklens.rules.registry import RuleRegistry
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator

CATEGORIES = {
    "network": "网络", "host": "主机", "cluster": "集群", "storage": "存储",
    "vm": "虚拟机", "vcenter": "vCenter", "vsan": "vSAN", "hardening": "安全加固",
}
STATUSES = {"failed", "passed", "not_applicable", "unavailable"}
FORMATS = {"HTML": ".html", "Word": ".docx"}
STATUS_LABELS = {"completed": "完成", "partial": "部分完成", "failed": "失败", "cancelled": "已取消"}
UNSPECIFIED_CUSTOMERS = {"未指定客户", "默认客户", "Default Customer"}


@dataclass
class BestPracticeRequest:
    env_id: str
    db_path: Path
    report_root: Path
    password: str | None = field(default=None, repr=False)


@dataclass
class BestPracticeResult:
    status: str
    run_id: str
    result_path: Path | None
    report_paths: dict[str, Path]
    counts: dict
    message_zh: str


def _counts():
    return {
        "checked": 0, "passed": 0, "failed": 0, "not_applicable": 0, "unavailable": 0,
        "by_level": dict.fromkeys(ORDER, 0),
        "by_category": {key: dict.fromkeys(("checked", "passed", "failed", "unavailable"), 0) for key in CATEGORIES},
    }


def _failed(status, run_id, reason):
    return BestPracticeResult(status, run_id, None, {}, _counts(), reason)


def _archive(request):
    db = Path(request.db_path).resolve()
    if not db.is_file():
        return None
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT v.vcenter_id,v.name,v.host,v.port,v.username,v.status,v.customer_id,v.site_id,c.customer_name "
            "FROM vcenters v JOIN customers c ON c.customer_id=v.customer_id WHERE v.vcenter_id=?",
            (request.env_id,),
        ).fetchone()
    return dict(row) if row else None


def _pack():
    path = project_resource_path("rulepacks", "builtin-bestpractice-v1")
    version = yaml.safe_load((path / "rulepack.yaml").read_text("utf-8"))["version"]
    validator = SchemaValidator()
    plugin = BestPracticePlugin()
    registry = RuleRegistry()
    definitions = [validator.validate_rule(row) for row in RulePackLoader().load_raw(path)]
    if not definitions:
        raise ValueError("最佳实践规则包为空。")
    if len({rule.rule_id for rule in definitions}) != len(definitions):
        raise ValueError("最佳实践规则编号重复。")
    for rule in definitions:
        if not rule.rule_id.startswith("VSL-BP-"):
            raise ValueError("最佳实践规则编号前缀无效。")
        if rule.category not in CATEGORIES or rule.risk_level.value not in ORDER or rule.condition.plugin_name != plugin.name:
            raise ValueError("最佳实践规则类别、等级或判定方式无效。")
        if rule.severity_policy.default_level.value not in ORDER or any(r["level"] not in ORDER for r in rule.severity_policy.rules):
            raise ValueError("最佳实践仅使用 P1 至 P3。")
        settings = rule.report.get("bestpractice") or {}
        for expression in (rule.condition.fail_when, rule.condition.pass_when,
                           settings.get("scope_when"), settings.get("applies_when")):
            if expression:
                plugin.expression.parse(expression)
    registry.register(definitions)
    return str(version), sorted(registry.executable_rules, key=lambda r: r.rule_id)


def _rule_objects(result):
    evidence = result.get("evidence") or {}
    if isinstance(rows := evidence.get("bestpractice_objects"), list) and rows:
        return rows
    status = result.get("result_status")
    return [{
        "object_type": result["object_type"], "object_name": result["object_name"], "object_path": result.get("object_path"),
        "status": status if status in STATUSES else "unavailable", "level": result.get("risk_level"),
        "observed": evidence.get("current_value"),
        "detail_zh": "本项资料不足或判定未完成。" if status not in {"failed","passed","not_applicable"} else
                     "本对象不在本项检查范围。" if status == "not_applicable" else "已取得检查结果。",
        "manual_review": False,
    }]


def _network_overview(objects):
    fields = {
        "pnics": ("device", "speed_mb", "link", "switch", "driver", "firmware", "mac", "driver_version"),
        "switches": ("name", "type", "mtu", "uplinks", "teaming", "version", "max_mtu", "lacp_enabled",
                     "configured_uplink_count", "security"),
        "portgroups": ("name", "switch", "vlan", "teaming", "security"),
        "vmks": ("device", "portgroup", "ip", "netmask", "gateway", "mtu", "netstack", "services",
                 "dhcp", "ipv6_enabled", "iscsi_bound", "iscsi_adapters"),
    }
    result = []
    for obj in objects:
        if obj["object_type"] != "HostSystem":
            continue
        prop = obj.get("properties", {})
        net = prop.get("bp_network") or {}
        lines = {"host": obj["object_name"], "cluster": prop.get("cluster")}
        for key, keys in fields.items():
            source = net.get("ports" if key == "portgroups" else key)
            lines[key] = [
                {f: row.get(f) for f in keys} for row in (source or ())
                if key != "portgroups" or row.get("name") is not None
            ]
        result.append(lines)
    return result


def _payload(env, run_id, version, rules, raw, evaluation, unfinished):
    objects = raw.get("objects") or []
    object_counts = Counter(row["object_type"] for row in objects)
    centers = [row.get("properties", {}) for row in objects if row["object_type"] == "vCenter"]
    results = defaultdict(list)
    for row in evaluation:
        results[row["rule_id"]].append(row)
    notes = list(raw.get("collection_notes") or [])
    warnings = raw.get("collection_warnings") or []
    if warnings:
        notes.append(f"有 {len(warnings)} 个采集接口未得到完整响应。")
    categories = {key: [] for key in CATEGORIES}
    summary = _counts()
    incomplete_evidence = False
    for rule in rules:
        is_reference = rule.category == "hardening"
        rows = results[rule.rule_id]
        evidence = [obj for row in rows for obj in _rule_objects(row)]
        missing_objects = unfinished and len(rows) < object_counts[rule.object_type]
        if missing_objects or (not evidence and unfinished):
            status = "failed" if any(x["status"] == "failed" for x in evidence) else "unavailable"
        else:
            status = summarize_status(evidence).value
        gaps = [r for r in evidence if r["status"] == "unavailable" and not r["manual_review"]]
        advisories = {r["detail_zh"] for r in evidence if r["manual_review"]}
        if gaps:
            incomplete_evidence |= not is_reference
            detail = " ".join(sorted({r["detail_zh"] for r in gaps}))
            notes.append(f"{rule.report_fields.check_name_zh or rule.report_fields.title_zh}：{detail}（{len(gaps)} 个对象）")
        if missing_objects:
            incomplete_evidence |= not is_reference
        notes.extend(sorted(advisories))
        levels = [row["level"] for row in evidence if row["status"] == "failed" and row["level"] in ORDER]
        level = min(levels, key=ORDER.__getitem__) if levels else None
        if status == "failed" and level is None:
            level = rule.risk_level.value
        totals = Counter(r["status"] for r in evidence)
        if not is_reference:
            summary[status] += 1
        category_summary = summary["by_category"][rule.category]
        if status in category_summary:
            category_summary[status] += 1
        if status in {"passed", "failed"}:
            if not is_reference:
                summary["checked"] += 1
            category_summary["checked"] += 1
        if level and not is_reference:
            summary["by_level"][level] += 1
        categories[rule.category].append({
            "rule_id": rule.rule_id, "object_type": rule.object_type, "title_zh": rule.report_fields.check_name_zh or rule.report_fields.title_zh,
            "check_zh": rule.report_fields.plain_summary_zh or rule.report_fields.summary_zh,
            "expected_zh": rule.evidence_schema.get("expected_value"),
            "status": status, "level": level,
            "failed_count": totals["failed"], "checked_count": totals["passed"] + totals["failed"],
            "objects": [{k: r.get(k) for k in ("object_type","object_name","object_path","status","observed","detail_zh")}
                        for r in evidence],
            "impact_zh": rule.report_fields.business_impact_zh, "advice_zh": rule.report_fields.remediation_zh,
            "steps_zh": rule.remediation.steps_zh, "references": rule.references,
        })

    customer = env["customer_name"] or ""
    address = archive_address(env["host"], env["port"])
    return {
        "schema_version": "bp-1",
        "meta": {
            "run_id": run_id, "report_name": None, "environment_name": environment_display_name(env["name"], address),
            "customer_name": "" if customer in UNSPECIFIED_CUSTOMERS else customer, "vcenter": address,
            "vcenter_version": centers[0].get("version") if centers else None,
            "collected_at": datetime.now(UTC).isoformat(), "tool_version": __version__,
            "rulepack_version": version, "rule_count": len(rules),
        },
        "inventory_overview": {
            "vcenters": object_counts["vCenter"], "clusters": object_counts["ClusterComputeResource"],
            "hosts": object_counts["HostSystem"], "vms": object_counts["VirtualMachine"], "datastores": object_counts["Datastore"],
            "vsan_clusters": sum(obj["object_type"] == "ClusterComputeResource" and
                                 obj.get("properties", {}).get("vsan_enabled") is True for obj in objects),
        },
        "summary": summary,
        "categories": [{"key": key, "name_zh": label, "items": categories[key]} for key, label in CATEGORIES.items()],
        "network_overview": _network_overview(objects),
        "collection_notes": list(dict.fromkeys(notes)),
    }, incomplete_evidence


def _write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8")


def _report_paths(outputs, stage):
    result = {}
    for label, extension in FORMATS.items():
        if not (path := outputs.get(label)):
            continue
        final = Path(path).resolve()
        if not final.is_relative_to(stage.resolve()) or not final.is_file() or final.suffix.casefold() != extension:
            raise ValueError(f"{label} 报告路径无效。")
        result[label] = final.relative_to(stage.resolve())
    return result


def _sanitize_payload(payload, password):
    meta = payload["meta"]
    for key in ("environment_name", "customer_name", "vcenter", "vcenter_version"):
        if meta[key] is not None:
            meta[key] = redact_credentials(meta[key], password)
    payload["network_overview"] = redact_record_credentials(payload["network_overview"], password)
    payload["collection_notes"] = [redact_credentials(note, password) for note in payload["collection_notes"]]
    for category in payload["categories"]:
        for item in category["items"]:
            for row in item["objects"]:
                for key in ("object_name", "object_path", "detail_zh"):
                    if row[key] is not None:
                        row[key] = redact_credentials(row[key], password)
                row["observed"] = redact_record_credentials(row["observed"], password)


def _render(payload, stage, password):
    from vstacklens.reports.bestpractice_report import render_bestpractice_reports

    # A damaged/incomplete document must not block publishing previously
    # collected evidence. Keep the renderer's scratch files separate.
    with tempfile.TemporaryDirectory(prefix=".bp-render-", dir=stage) as temporary:
        work = Path(temporary)
        formats = _report_paths(render_bestpractice_reports(payload, work), work)
        ensure_artifacts_safe([p for p in work.rglob("*") if p.is_file()], secrets=(password,))
        for path in work.iterdir():
            if path.name in {"bestpractice_result.json", "inventory.json", "desktop-task.json"}:
                raise ValueError("报告文件名与保留文件冲突。")
        for path in work.iterdir():
            path.rename(stage / path.name)
    return formats


def _publish(request, env, run_id, payload, inventory, password, status, message, notify, stop):
    # A directory name is reserved by the atomic rename, not by an existing
    # standard inspection run. Never place outputs below an existing report.
    root = Path(request.report_root).resolve()
    scope = (root / "bestpractice" / request.env_id).resolve()
    if not scope.is_relative_to(root) or scope.parts[-2:] != ("bestpractice", request.env_id):
        raise ValueError("最佳实践输出目录无效。")
    address = payload["meta"]["vcenter"]
    display = redact_credentials(report_environment(env["name"], address, host=env["host"]), password)
    title = report_name(payload["meta"]["customer_name"], display, kind="bestpractice", existing=output_names(scope))
    payload["meta"]["report_name"] = title
    destination = scope / title
    with staged_report(destination) as (stage, published):
        if published != destination:
            raise FileExistsError("最佳实践输出目录已被另一项任务使用。")
        if stop():
            status, message = "cancelled", "巡检已停止，已保留取得的配置和判定结果。"
        formats = {}
        if status != "cancelled":
            notify(86, "正在生成最佳实践报告")
            try:
                formats = _render(payload, stage, password)
                if set(formats) != set(FORMATS):
                    raise ValueError("报告格式未全部生成。")
            except Exception:
                status, message = "partial", "已保存巡检结果，HTML 或 Word 报告未能全部生成。"
                payload["collection_notes"].append(message)
        if stop():
            status, message = "cancelled", "巡检已停止，已保留取得的配置和判定结果。"
        result_path = stage / "bestpractice_result.json"
        _write_json(result_path, payload)
        _write_json(stage / "inventory.json", inventory)
        published_formats = {label: published / path for label, path in formats.items()}
        write_delivery(stage, {
            "kind": "bestpractice", "environment_id": request.env_id, "run_id": run_id,
            "title": title, "customer_name": payload["meta"]["customer_name"],
            "environment_name": payload["meta"]["environment_name"], "status": STATUS_LABELS[status],
            "run_status": status, "message_zh": message, "summary": payload["summary"],
            "result_path": str(published / result_path.name),
            "formats": {label: str(path) for label, path in published_formats.items()},
        })
        ensure_artifacts_safe([path for path in stage.rglob("*") if path.is_file()], secrets=(password,))
    if status != "cancelled":
        notify(100, message)
    return BestPracticeResult(status, run_id, published / "bestpractice_result.json", published_formats, payload["summary"], message)


def run_bestpractice(request, progress=None, cancel=None) -> BestPracticeResult:
    run_id = new_id("bp")
    cancelled = False

    def stop():
        nonlocal cancelled
        cancelled = cancelled or bool(cancel and cancel())
        return cancelled

    def notify(percent, label):
        if progress is not None:
            progress(percent, label)

    try:
        if not request.env_id or request.env_id in {".", ".."} or safe_name(request.env_id) != request.env_id:
            return _failed("failed", run_id, "环境标识无效。")
        if stop():
            return _failed("cancelled", run_id, "巡检已取消。")
        env = _archive(request)
        if env is None or env["status"] != "active":
            return _failed("failed", run_id, "找不到已启用的 vCenter 环境。")
        # Environment archives persist username only. Use the same transient
        # password model as standard inspection, without any new password store.
        username = str(env["username"] or "").strip()
        if not username:
            return _failed("needs_credentials", run_id, "请先在环境档案中填写 vCenter 用户名。")
        if not (password := request.password):
            return _failed("needs_credentials", run_id, "请输入本次巡检使用的 vCenter 密码。")
        version, rules = _pack()
        plan = CollectionPlanner().build(rules)
        endpoint = normalize_vcenter_address(env["host"], env["port"])
        context = RunContext(run_id=run_id, customer_id=env["customer_id"], site_id=env["site_id"],
                             vcenter_id=env["vcenter_id"], db_path=Path(request.db_path))
        notify(10, "正在连接 vCenter")
        settings = CollectionSettings.load()
        collector = PyVmomiCollector(endpoint.host, username, password, endpoint.port, tls_policy.verify_peer_certificate(),
                                    timeout=settings.request_timeout, retry_attempts=settings.retry_attempts, cancel_requested=stop)
        raw = collector.collect(context, plan, lambda stage, percent: notify(percent, stage))
        if raw.get("collection_status") == "cancelled":
            cancelled = True
        if not raw.get("objects"):
            return _failed("cancelled" if stop() else "failed", run_id,
                           "巡检已取消。" if stop() else "未取得 vCenter 清单或配置，巡检未完成。")
        notify(68, "正在对照最佳实践判定")
        inventory = InventoryNormalizer().normalize(raw)
        plugins = PluginRegistry()
        plugins.register(BestPracticePlugin.name, BestPracticePlugin())
        rows = RuleExecutor(plugin_registry=plugins).execute(context, inventory, rules, cancel=stop)
        unfinished = stop() or raw.get("inventory_complete") is False
        payload, gaps = _payload(env, run_id, version, rules, raw, rows, unfinished)
        selected = {key: raw.get(key) for key in ("objects", "collection_status", "collection_notes", "inventory_complete")}
        selected["run_id"] = run_id
        _sanitize_payload(payload, password)
        selected = redact_record_credentials(selected, password)
        partial = gaps or raw.get("collection_status") != "collected"
        status = "partial" if partial else "completed"
        message = "部分配置无法判断，已保留取得的检查结果。" if partial else "最佳实践巡检已完成。"
        return _publish(request, env, run_id, payload, selected, password, status, message, notify, stop)
    except BestPracticeScopeError as error:
        return _failed("failed", run_id, str(error))
    except Exception as error:
        if stop():
            return _failed("cancelled", run_id, "巡检已停止。")
        if type(error).__name__ == "vim.fault.InvalidLogin":
            return _failed("needs_credentials", run_id, "vCenter 凭据无效，请核对后重新输入。")
        return _failed("failed", run_id, "最佳实践巡检未完成，请核对环境连接、读取权限、规则包和输出目录。")
