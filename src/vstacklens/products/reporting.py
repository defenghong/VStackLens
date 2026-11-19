"""Shared, presentation-only product sections for the existing report engines.

The original module evidence stays in ReportData. Display deduplication requires
an explicit identity, fact, time and measurement convention; names and addresses
never establish identity. Product observations do not change vSphere grades.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any

from vstacklens.reports.report_model import (
    CustomerInfo, EnvironmentSummary, HealthScore, ReportData, ReportInfo, RiskSummary,
)
from vstacklens.products.cluster_merge import cluster_groups
from vstacklens.products.native_alerts import alarm_identity, native_alert_display, saved_alarm_grades, group_native_alerts
from vstacklens.products.management_scope import alarm_lifecycle_of, module_scope, scoped_checks


PRODUCT_NAMES = {"vcenter": "VC／vSAN", "nsx": "NSX", "avi": "AVI"}
STATUS_NAMES = {
    "normal": "正常", "abnormal": "异常", "attention": "需要关注",
    "not_deployed": "未部署", "not_applicable": "不适用",
    "permission_denied": "权限不足", "unsupported": "接口不支持",
    "collection_failed": "采集失败", "insufficient_data": "数据不足",
    "cancelled": "已取消",
}
VERIFY_NAMES = {
    "unverified": "待验证", "offline_sample": "离线样本", "offline_replay": "离线重放",
    "live_observed": "现场读取", "live_compared": "现场逐项对照",
    "live_business_verified": "真实业务验收", "live_business": "真实业务验收", "not_validated": "待验证",
}
INVALID_STATUSES = {"permission_denied", "unsupported", "collection_failed", "insufficient_data", "cancelled"}
VERIFIED_LEVELS = {"live_compared", "live_business_verified", "live_business"}
FIELD_NAMES = {
    "state": "状态", "status": "状态", "field_missing": "缺失字段", "name": "名称", "display_name": "名称",
    "id": "标识", "uuid": "UUID", "node_id": "节点标识", "version": "版本", "build": "构建号",
    "enabled": "已启用", "configured": "已配置", "description": "说明", "summary": "说明",
    "count": "数量", "total": "总数", "members": "成员", "nodes": "节点", "servers": "服务器",
    "address": "地址", "ip_address": "IP 地址", "port": "端口", "protocol": "协议",
    "expiry": "到期时间", "expiration_time": "到期时间", "not_after": "有效期至", "not_before": "有效期起",
    "uptime": "运行时间", "cpu_cores": "CPU 核数", "mem_used": "已用内存", "mem_total": "总内存",
    "disk_space_used": "磁盘已用空间", "disk_space_total": "磁盘总空间", "last_success": "最近成功",
    "last_failure": "最近失败", "schedule": "计划", "result": "结果", "certificate": "证书",
    "certificates": "证书", "native_alerts": "原生告警", "severity": "原生严重程度",
}
EXECUTION_NAMES = {"completed": "完成", "partial": "部分完成", "failed": "失败", "running": "执行中",
                   "pending": "等待", "not_run": "未执行", "cancelled": "已取消", "complete": "完整", "diagnostic_only": "仅失败诊断"}
PRODUCT_EVIDENCE_BASENAME = "inspection-evidence"


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _record_ref(target_id: str, kind: str, ordinal: Any, record: Any) -> str:
    value = {"target_id": target_id, "kind": kind, "ordinal": ordinal, "record": record}
    return "E-" + hashlib.sha256(_canonical_bytes(value)).hexdigest()[:12].upper()


def build_product_evidence(report: ReportData) -> dict:
    """Return complete public modules and a lossless index; never write files."""
    modules = deepcopy(report.product_modules)
    index = []
    for mi, module in enumerate(modules):
        target = str(module.get("target_id") or "")
        index.append({"evidence_id": _record_ref(target, "module", 0, module), "product": module.get("product"),
                      "target_id": target, "kind": "module", "ordinal": 0, "pointer": f"/modules/{mi}",
                      "check_id": "", "object_id": "", "collected_at": module.get("completed_at") or module.get("started_at")})
        for kind, field in (("check", "checks"), ("inventory", "inventory"), ("native_alert", "native_alerts")):
            value = module.get(field) or []
            entries = list(enumerate(value)) if isinstance(value, list) else list(value.items()) if isinstance(value, dict) else [(0, value)]
            for ordinal, record in entries:
                token = str(ordinal).replace("~", "~0").replace("/", "~1")
                item = record if isinstance(record, dict) else {}
                index.append({"evidence_id": _record_ref(target, kind, ordinal, record),
                              "product": module.get("product"), "target_id": target, "kind": kind,
                              "ordinal": ordinal, "pointer": f"/modules/{mi}/{field}/{token}",
                              "check_id": item.get("check_id", ""),
                              "object_id": item.get("object_id") or item.get("uuid") or item.get("id") or "",
                              "collected_at": item.get("collected_at") or module.get("completed_at") or module.get("started_at")})
    for index_number, entry in enumerate(index, 1):
        entry['display_ref'] = f'资料 {index_number}'
    return {"schema_version": "vstacklens-product-evidence-1", "reference_scheme": "global-label/1", "run_id": report.report_info.run_id,
            "generated_at": report.report_info.generated_at, "customer": report.customer_info.model_dump(),
            "selected_products": list(report.selected_products), "modules": modules, "record_index": index}


def product_evidence_bytes(report: ReportData) -> bytes:
    return _canonical_bytes(build_product_evidence(report))


def product_evidence_filename(report: ReportData) -> str:
    return f"{PRODUCT_EVIDENCE_BASENAME}-{hashlib.sha256(product_evidence_bytes(report)).hexdigest()[:12]}.json"


def validate_product_coverage(report: ReportData, view: dict, evidence: dict) -> dict:
    """Fail closed if a body reference or complete original record is missing."""
    expected = build_product_evidence(report)
    if evidence != expected:
        raise ValueError("工程证据与当次完整模块不一致，禁止发布正文。")
    by_id = {entry["evidence_id"]: entry for entry in evidence["record_index"]}
    if len(by_id) != len(evidence["record_index"]):
        raise ValueError("工程证据编号重复，禁止发布正文。")
    for entry in by_id.values():
        node: Any = evidence
        for token in entry["pointer"].lstrip("/").split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            node = node[int(token)] if isinstance(node, list) else node[token]
        if entry["evidence_id"] != _record_ref(entry["target_id"], entry["kind"], entry["ordinal"], node):
            raise ValueError("证据索引无法准确定位原始记录。")
    referenced = set()
    check_buckets = set()
    evidence_lookup = {(entry["target_id"], entry["kind"], entry["ordinal"]): entry["evidence_id"]
                       for entry in by_id.values()}
    modules, refs, represented = _cluster_projection(_section_modules(report), evidence_lookup)
    for section in view.get("sections") or []:
        body = section.get("body") or {}
        referenced.update(body.get("evidence_ids") or [])
        check_buckets.update(body.get("check_evidence_ids") or [])
        problem_refs = {ref for item in body.get("concerns") or [] for ref in item.get("evidence_ids") or []}
        problem_refs.update(ref for row in body.get("certificate_rows") or [] if "异常" in row[3] for ref in row[-1].split("、"))
        visible_rows = [row for table in body.get("tables") or [] for row in table.get("rows") or []]
        for module in modules:
            if module.get("target_id") != section.get("target_id"):
                continue
            for ordinal, check in enumerate(module.get("checks") or []):
                if check.get("status") == "abnormal" and refs[(str(module.get("target_id")), "check", ordinal)] not in problem_refs:
                    raise ValueError("正文遗漏了异常检查或其具体对象，禁止发布。")
            for affected in _module_attention_objects(module, refs):
                expected_object, expected_state, expected_ref = affected['object'], affected['state'], affected['evidence_id']
                if body.get('display_refs'):
                    from .customer_text import client_text
                    expected_object = client_text(expected_object, identifier=True)
                    expected_state = client_text(expected_state)
                    expected_ref = body['display_refs'].get(expected_ref, expected_ref)
                if not any(len(row) >= 3 and row[0] == expected_object and row[1] == expected_state
                           and expected_ref in row[-1].split("、") for row in visible_rows):
                    raise ValueError("正文遗漏了聚合记录中已有原生异常状态的具体对象，禁止发布。")
    if not referenced <= set(by_id):
        raise ValueError("正文包含不存在的工程证据编号。")
    section_ids = {section["target_id"] for section in view.get("sections") or []}
    if section_ids != set(represented) or len(section_ids) != len(view.get("sections") or []):
        raise ValueError("正文缺少产品检查章节。")
    applicable = {entry["evidence_id"] for entry in by_id.values() if entry["kind"] == "check"
                  and any(entry["target_id"] in represented[key] for key in section_ids)}
    if applicable != check_buckets:
        raise ValueError("检查记录没有全部归入正文或集中证据目录。")
    return {"original_records": len(by_id), "indexed_records": len(by_id),
            "product_checks": len(applicable), "classified_product_checks": len(check_buckets),
            "body_references_valid": True, "original_modules_equal": True}


class NoValidInspectionData(ValueError):
    """Diagnostic evidence may be retained, but a health report must not publish."""


def _plain(value: Any) -> str:
    if value is None or value == "":
        return "未采集"
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, dict):
        return "\n".join(f"{FIELD_NAMES.get(str(k), str(k))}：{_plain(v)}" for k, v in value.items()) or "已读取空对象"
    if isinstance(value, (list, tuple)):
        return "\n".join(f"{index + 1}. {_plain(item)}" for index, item in enumerate(value)) or "已读取空列表"
    return str(value)


def _unique(items: list[Any]) -> list[Any]:
    found: set[str] = set()
    result = []
    for value in items:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        if encoded not in found:
            found.add(encoded)
            result.append(deepcopy(value))
    return result


def _segments(text: str, *, characters=850, lines=12) -> list[str]:
    """Bound table cell height without dropping any reading value or evidence."""
    result, pending = [], ""
    for line in str(text).splitlines(keepends=True) or ["未采集"]:
        while len(line) > characters:
            if pending:
                result.append(pending); pending = ""
            result.append(line[:characters]); line = line[characters:]
        if pending and (len(pending) + len(line) > characters or pending.count("\n") >= lines):
            result.append(pending); pending = ""
        pending += line
    if pending:
        result.append(pending)
    return result


def _check_details(check: dict) -> list[dict]:
    values = [
        ("实际状态或值", check["summary"] + "\n" + check["value"]),
        ("采集来源与时间", check["source"] + "\n" + check["time"]),
        ("判断与版本依据", check["judgement"] + " " + check["native_severity"] + "\n" + check["basis"] + "\n" + check["version_basis"]),
        ("验证与完整性", f"{check['verification']} · {check['completeness']} · 原记录 {check['evidence_count']} 条"),
        ("已确认影响", check["impact"]), ("检查限制", check["limits"]), ("下一步核查", check["recommendation"]),
    ]
    return [{"label": label + ("（续）" if index else ""), "text": chunk}
            for label, value in values for index, chunk in enumerate(_segments(value))]


def _valid_check(check: dict) -> bool:
    # A successful API reporting an empty object set is valid evidence of scope.
    # Unsupported/denied/failed records never contribute to healthy coverage.
    from .model import has_observed_result
    return ((check.get("status") in STATUS_NAMES and check.get("status") not in INVALID_STATUSES
             and bool(check.get("sources"))) or has_observed_result(check))


def _legacy_valid(report: ReportData) -> bool:
    if not report.environment_summary.checked_object_total or not (report.asset_inventory or {}).get("total"):
        return False
    for record in ((report.asset_inventory or {}).get("details") or {}).get("vCenter") or []:
        properties = record.get("properties") or {}
        if isinstance(properties.get("properties"), dict):
            properties = properties["properties"]
        if properties.get("connected") is False or properties.get("collection_mode") == "connection_failed":
            return False
    return True


def _trusted_scope(module: dict, check: dict) -> tuple:
    identity = check.get("trusted_identity") or module.get("target_identity") or {}
    customer = str(module.get("customer_id") or "")
    if (isinstance(identity, dict) and identity.get("verified") is True
            and identity.get("canonical_object_id") and customer):
        return customer, str(identity["canonical_object_id"])
    # Even a repeated name/IP within a customer does not establish sameness.
    return customer, str(module.get("target_id") or ""), str(check.get("object_id") or "")


def _dedupe_key(module: dict, check: dict) -> tuple | None:
    sources = check.get("sources") or []
    stamps = sorted({str(s.get("collected_at")) for s in sources if s.get("collected_at")})
    stamp = str(check.get("collected_at") or "") or (stamps[0] if len(stamps) == 1 else "")
    fact = str(check.get("fact_id") or check.get("check_id") or "")
    object_id = str(check.get("object_id") or "")
    scope = _trusted_scope(module, check)
    if not fact or not stamp or not module.get("target_id") or not object_id:
        return None
    # Product and evidence convention distinguish device resources, certificates,
    # native alerts and superficially similar facts from other products.
    return (scope, str(module.get("product")), object_id, fact, stamp,
            str(check.get("unit") or ""), _plain(check.get("measurement_window") or ""),
            str(check.get("judgement") or "PROGRAM"), str(check.get("basis") or ""))


def deduplicate_observations(modules: list[dict]) -> tuple[list[dict], list[dict]]:
    rows: list[dict] = []
    seen: dict[tuple, dict] = {}
    conflicts: list[dict] = []
    for module_index, module in enumerate(modules):
        for check_index, original in enumerate(scoped_checks(module)):
            check = deepcopy(original)
            check.update(product=module.get("product", ""), target_id=module.get("target_id", ""),
                         target_name=module.get("target_name", ""),
                         evidence_records=[{"module_index": module_index, "check_index": check_index,
                                            "target_id": module.get("target_id"), "object_id": check.get("object_id")}],
                         affected_target_ids=[module.get("target_id")])
            key = _dedupe_key(module, original)
            previous = seen.get(key) if key is not None else None
            comparable = ("status", "values", "summary", "native_severity", "completeness", "verification")
            if previous is not None and all(previous.get(k) == check.get(k) for k in comparable):
                previous["sources"] = _unique([*(previous.get("sources") or []), *(check.get("sources") or [])])
                previous["evidence_records"].extend(check["evidence_records"])
                previous["affected_target_ids"] = _unique([*previous["affected_target_ids"], *check["affected_target_ids"]])
                continue
            if previous is not None:
                conflict = {"product": module.get("product"), "target_id": module.get("target_id"),
                            "object_id": check.get("object_id"), "fact_id": check.get("fact_id") or check.get("check_id"),
                            "reason": "相同对象、事实、采集时间和口径存在不同记录；全部保留，需核查。"}
                conflicts.append(conflict)
                check["conflict"] = previous["conflict"] = conflict["reason"]
            rows.append(check)
            if key is not None and previous is None:
                seen[key] = check
    return rows, _unique(conflicts)


def build_integrated_report(run_id, targets, modules, title, *, legacy_report=None) -> ReportData:
    """Compose immutable product sections around the existing vSphere report."""
    from vstacklens.products.store import _public as validate_public
    try:
        public_modules = validate_public(deepcopy(modules))
    except ValueError as exc:
        raise ValueError('产品结果未通过交付检查。' + str(exc)) from None
    target_by_id = {t.target_id: t for t in targets}
    for module in public_modules:
        target = target_by_id.get(module.get("target_id"))
        if target is None or target.product != module.get('product'):
            raise ValueError('结果不属于本次选择的产品目标，禁止混入报告。')
        if target:
            module["customer_id"] = target.customer_id
            module["site_id"] = target.site_id
    products = list(dict.fromkeys(str(t.product) for t in targets))
    projected = _cluster_projection(public_modules)[0]
    valid_count = sum(_valid_check(c) for m in projected for c in m.get("checks") or [])
    legacy_reports = list(legacy_report) if isinstance(legacy_report, (list, tuple)) else [legacy_report] if legacy_report else []
    legacy_reports = [r for r in legacy_reports if _legacy_valid(r)]
    legacy_valid = bool(legacy_reports)
    if not valid_count and not legacy_valid:
        raise NoValidInspectionData("所选模块均未取得有效检查数据，不能生成健康报告；请查看各目标失败诊断。")
    generated = datetime.now(timezone.utc).isoformat()
    if legacy_reports:
        report = legacy_reports[0].model_copy(deep=True)
        report.report_info.run_id = run_id
        report.report_info.report_id = f"report-{run_id}"
        report.report_info.generated_at = generated
    else:
        customers = list(dict.fromkeys(name for t in targets if (name := _display_customer(t.customer_name))))
        sites = list(dict.fromkeys(site for t in targets if (site := _display_site(t.site_name))))
        report = ReportData(
            report_info=ReportInfo(report_id=f"report-{run_id}", run_id=run_id, generated_at=generated),
            customer_info=CustomerInfo(customer_name="、".join(customers),
                                       site_name="、".join(sites), vcenter="",
                                       project_name="NSX／AVI 巡检"),
            environment_summary=EnvironmentSummary(scope_statement="所选产品管理端及现有业务对象的只读检查",
                                                   checked_object_total=0),
            health_score=HealthScore(score=None, grade="未评分", label="评估受限", assessment_limited=True,
                                     explanation="按产品展示已采集状态和覆盖限制；不计算跨产品健康分数。"),
            risk_summary=RiskSummary(),
        )
    if any(product in {"nsx", "avi"} for product in products):
        report.customer_info.site_name = _display_site(report.customer_info.site_name)
    report.customer_info.customer_name = _display_customer(report.customer_info.customer_name)
    report.report_info.report_title = str(title or "VStackLens 综合巡检报告")
    report.selected_products = products
    report.product_modules = public_modules
    observations, conflicts = deduplicate_observations([m for m in projected if m.get("product") != "vcenter"])
    counts = Counter(c.get("status", "insufficient_data") for c in observations)
    verified = sum(c.get("status") == "normal" and c.get("verification") in VERIFIED_LEVELS for c in observations)
    report.integration_summary = {
        "run_id": run_id, "selected_products": products, "valid_observations": valid_count,
        "observation_count": len(observations), "status_counts": dict(counts), "verified_pass": verified,
        "conflicts": conflicts, "legacy_present": legacy_valid,
        "limitations": _unique(["数据读取及配置状态不能证明业务流量已实际生效。",
                                 "离线样本、现场读取和逐项现场对照分别标记；待验收能力不计入检查通过。",
                                 *[str(x) for m in public_modules for x in m.get("limitations") or []]]),
    }
    vc_targets = [t for t in targets if t.product == "vcenter"]
    assessments = []
    for index, legacy in enumerate(legacy_reports):
        explicit_id = legacy.integration_summary.get("legacy_target_id")
        matched = next((t for t in vc_targets if t.target_id == explicit_id), None) if explicit_id else (vc_targets[index] if index < len(vc_targets) else None)
        assessments.append({"target_id": matched.target_id if matched else explicit_id or legacy.report_info.run_id,
                            "target_name": matched.name if matched else legacy.integration_summary.get("legacy_target_name") or legacy.customer_info.vcenter,
                            "legacy_run_id": legacy.report_info.run_id, "score": legacy.health_score.score,
                            "grade": legacy.health_score.grade, "health": legacy.health_score.model_dump(),
                            "history_visible": legacy.history_visible, "report": legacy.model_dump()})
    report.integration_summary["legacy_assessments"] = assessments
    if len(assessments) > 1:
        report.health_score = HealthScore(score=None, grade="分别评估", label="分产品评估", assessment_limited=True,
                                         explanation="各 vCenter 保留各自原始评分和结论，不计算跨目标或跨产品总分。")
        report.integration_summary["score_scope"] = {"kind": "per_vcenter", "target_ids": [r["target_id"] for r in assessments],
                                                     "note": "各 vCenter 分别保留原始评分及结论，不计算跨目标或跨产品总分。"}
    elif assessments:
        report.integration_summary["score_scope"] = {"kind": "single_vcenter", "target_id": assessments[0]["target_id"],
                                                     "note": ""}
    else:
        report.integration_summary["score_scope"] = {"kind": "none", "note": "NSX／AVI 不计算健康分数。"}
    observations, conflicts = deduplicate_observations(_cluster_projection(_section_modules(report))[0])
    report.integration_summary.update(
        observation_count=len(observations), conflicts=conflicts,
        status_counts=dict(Counter(c.get("status", "insufficient_data") for c in observations)),
        verified_pass=sum(c.get("status") == "normal" and c.get("verification") in VERIFIED_LEVELS for c in observations),
    )
    return report


def legacy_assessment_reports(report: ReportData) -> list[tuple[dict, ReportData]]:
    assessments = []
    for entry in report.integration_summary.get("legacy_assessments") or []:
        original = ReportData.model_validate(entry["report"])
        if any(product in {"nsx", "avi"} for product in report.selected_products):
            original.customer_info.customer_name = _display_customer(original.customer_info.customer_name)
            original.customer_info.site_name = _display_site(original.customer_info.site_name)
        assessments.append((entry, original))
    return assessments


def has_legacy_sections(report: ReportData) -> bool:
    if not report.product_modules and not report.integration_summary:
        return "vcenter" in report.selected_products
    return bool(report.integration_summary.get("legacy_present") and report.integration_summary.get("legacy_assessments"))


def _section_modules(report: ReportData) -> list[dict]:
    successful_ids = {r["target_id"] for r in report.integration_summary.get("legacy_assessments") or []}
    return [m for m in report.product_modules or []
            if m.get("product") != "vcenter" or m.get("target_id") not in successful_ids]


def _display_site(value: str) -> str:
    value = (value or "").strip()
    return "" if value.casefold() in {"未指定站点", "默认站点", "default site"} else value


def _cluster_projection(modules, evidence_lookup=None):
    """Return customer modules and map projected rows to unmodified evidence."""
    projected, refs, represented = [], dict(evidence_lookup or {}), {}
    for group in cluster_groups(modules):
        primary = group[0]
        target = str(primary["target_id"])
        represented[target] = [str(module["target_id"]) for module in group]
        if len(group) == 1:
            projected.append(primary)
            continue
        merged = dict(primary)
        merged["target_address"] = " / ".join(_unique([module["target_address"] for module in group]))
        merged["limitations"] = _unique([text for module in group for text in module.get("limitations") or []])
        merged["errors"] = _unique([error for module in group for error in module.get("errors") or []])
        for key in ("collection_state", "analysis_state"):
            if len({module.get(key) for module in group}) > 1:
                merged[key] = "partial"
        for kind, field in (("check", "checks"), ("inventory", "inventory"), ("native_alert", "native_alerts")):
            if kind == "inventory" and any(not isinstance(module.get(field), list) for module in group):
                raise ValueError("集群结果缺少可合并的对象清单。")
            records, from_other_target = [], set()
            for module in group:
                source = str(module["target_id"])
                signatures = set()
                for ordinal, record in enumerate(module.get(field) or []):
                    comparison = record
                    if kind == "check":
                        comparison = {key: record.get(key) for key in
                                      ("check_id", "object_id", "status", "values", "completeness", "verification")}
                        risk = record.get("risk_assessment") or {}
                        comparison["risk"] = [risk.get("state"), [(
                            finding.get("object_id") if finding.get("object_id") != source else None,
                            finding.get("level"), finding.get("fact")
                        ) for finding in risk.get("findings") or []]]
                    elif kind == "native_alert":
                        comparison = {key: value for key, value in record.items() if key != "collected_at"}
                    signature = _canonical_bytes(comparison)
                    signatures.add(signature)
                    if signature in from_other_target:
                        continue
                    if evidence_lookup is not None:
                        refs[(target, kind, len(records))] = evidence_lookup[(source, kind, ordinal)]
                    records.append(record)
                # Records repeated inside one endpoint may represent different
                # observations. Suppress repeats only across separate aliases.
                from_other_target.update(signatures)
            merged[field] = records
        projected.append(merged)
    return projected, refs, represented


def _table_view(title: str, columns: list[str], rows: list[list[str]], evidence_ids=(), weights=None) -> dict:
    return {"title": title, "columns": columns, "weights": weights or [1] * len(columns),
            "rows": rows, "evidence_ids": _unique(list(evidence_ids))}


def _refs_text(refs) -> str:
    return "、".join(_unique([str(value) for value in refs if value]))


def _named(value: dict, default="未命名对象") -> str:
    for key in ("object_name", "name", "display_name", "server", "ip_address", "address", "host_name", "hostname", "node_name", "service", "interface_id", "ip"):
        item = value.get(key)
        if isinstance(item, (str, int, float)) and str(item).strip() and not re.fullmatch(r"[a-fA-F0-9-]{32,}", str(item)):
            return str(item)
    return default


def _status_text(value: Any) -> str:
    from .customer_text import NAMES
    if isinstance(value, (dict, list)):
        return '状态资料不足'
    if isinstance(value, bool):
        return _plain(value)
    text = str(value or '').strip()
    key = text.upper()
    labels = {'NOT_RUNNING': '已停止', 'UNREACHABLE': '不可达', 'READ_ONLY': '只读',
              'OPER_FAILED': '运行异常', 'INSTALL_FAILED': '安装失败', 'UPGRADE_FAILED': '升级失败',
              'SE_STATE_DOWN': '服务引擎停止', 'SERVER_STATE_DOWN': '后端服务器停止',
              'ALERT_HIGH': '高', 'ALERT_MEDIUM': '中', 'ALERT_LOW': '低', 'ALERT_CRITICAL': '严重'}
    if key in labels or key in NAMES:
        return labels.get(key) or NAMES[key]
    if not text or re.fullmatch(r'[A-Za-z0-9_ -]+', text):
        return '资料不足'
    return text


def _body_identifier(text: Any) -> str:
    from vstacklens.reports.customer_format import INTERNAL_UUID
    return INTERNAL_UUID.sub("对象标识见证据", str(text))


def _attention_objects(value: Any, default_name: str, ref: str) -> list[dict]:
    """Find explicitly reported non-normal states, not configuration counters.

    This does not assign fault severity or service criticality. A stopped,
    disabled or role-specific service is displayed with its native state and a
    suitability note; it is never silently promoted to a critical fault.
    """
    states = {"DOWN", "FAILED", "FAILURE", "ERROR", "STOPPED", "NOT_RUNNING", "DISCONNECTED", "UNREACHABLE", "DEGRADED", "UNKNOWN", "UNAVAILABLE",
              "UNSTABLE", "UNHEALTHY", "READ_ONLY", "INSTALL_FAILED", "UPGRADE_FAILED",
              "OPER_DOWN", "OPER_FAILED", "CLUSTER_DOWN", "CLUSTER_FAILED", "CLUSTER_INACTIVE", "CLUSTER_UNREACHABLE", "SE_STATE_DOWN", "SERVER_STATE_DOWN"}
    # Explicit runtime fields projected by the adapters. Provenance fields
    # such as origin_status=unknown are configuration metadata, not faults.
    keys = {"state", "status", "runtime_state", "monitor_runtime_state", "connection_status", "connection_state", "health_status", "health", "overall_status",
            "admin_status", "link_status", "registration_status", "compute_manager_status", "inventory_sync_status",
            "mgmt_connection_status", "high_availability_status", "vtep_state", "storage_state", "host_node_deployment_status",
            "mpa_connectivity_status", "lcp_connectivity_status", "mgmt_cluster_status", "control_cluster_status"}
    labels = {'runtime_state': '服务生命周期', 'monitor_runtime_state': '监控生命周期', 'health': '原生健康',
              'admin_status': '管理状态', 'link_status': '链路状态', 'state': '原生状态', 'status': '原生状态',
              'connection_status': '连接状态', 'connection_state': '连接状态', 'registration_status': '登记状态',
              'compute_manager_status': '计算管理器状态', 'inventory_sync_status': '清单同步状态',
              'mgmt_connection_status': '管理连接状态', 'high_availability_status': '高可用状态'}
    result = []
    def walk(node, inherited, path):
        if isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, inherited, path + f"/{index}")
            return
        if not isinstance(node, dict):
            return
        name = _named(node, "")
        if not name and isinstance(node.get("neighbor_address"), str):
            name = node["neighbor_address"]
        if not name and isinstance(node.get("remote_ip"), str):
            name = node["remote_ip"]
        ip = node.get("ip")
        if not name and isinstance(ip, dict) and ip.get("addr"):
            name = str(ip["addr"]) + (f":{node['port']}" if node.get("port") is not None else "")
        if not name and isinstance(node.get("server"), dict):
            server = node["server"]; ip = server.get("ip")
            if isinstance(ip, dict) and ip.get("addr"):
                name = str(ip["addr"]) + (f":{server['port']}" if server.get("port") is not None else "")
        name = name or inherited
        for key, native in node.items():
            normalized = native.upper().replace(" ", "_") if isinstance(native, str) else ""
            bad_state = key in keys and isinstance(native, str) and (normalized in states or normalized.endswith("_FAILED"))
            if "bgp_status" in path and key == "connection_status" and normalized in {
                "IDLE", "CONNECT", "ACTIVE", "OPEN_SENT", "OPEN_CONFIRM", "NOT_ESTABLISHED"
            }:
                bad_state = True
            if normalized in {'UNKNOWN', 'UNAVAILABLE'} and key not in labels.keys() - {'state', 'status'}:
                bad_state = False  # No meaningful field is known; retain the raw record in engineering evidence.
            bad_health = key in {"is_healthy", "is_server_up", "is_up"} and native is False
            if bad_state or bad_health:
                state = str(native) if bad_state else "设备报告不健康"
                if "bgp_status" in path and key == "connection_status" and normalized in {
                    "IDLE", "CONNECT", "ACTIVE", "OPEN_SENT", "OPEN_CONFIRM", "NOT_ESTABLISHED"
                }:
                    state = "BGP 连接尚未建立"
                note = '配置已停用' if node.get('enabled') is False or node.get('admin_state') is False else ''
                if node.get('role_applicability') == 'requires_role_review':
                    note = ('该服务已停止，请确认是否为有意停用。' if normalized in {'DOWN', 'STOPPED', 'NOT_RUNNING'}
                            else '请核对该服务的启用配置。')
                if not note and isinstance(node.get('description'), str):
                    note = node['description']
                result.append({"object": _body_identifier(name), "state": _body_identifier(_status_text(state)), "note": note,
                               "evidence_id": ref, "source_path": path + "/" + key})
            if isinstance(native, (dict, list)):
                walk(native, name, path + "/" + key)
    walk(value, default_name, "values")
    grouped = {}
    for item in result:
        key = (item["evidence_id"], item["object"], item["source_path"].rsplit("/", 1)[0])
        grouped.setdefault(key, []).append(item)
    combined = []
    for items in grouped.values():
        item = deepcopy(items[0])
        if len(items) > 1 or any('资料不足' in record['state'] for record in items):
            item["state"] = "；".join(labels.get(record["source_path"].rsplit("/", 1)[-1], "读取状态") + "：" + record["state"] for record in items)
        item["source_paths"] = [record["source_path"] for record in items]
        combined.append(item)
    return combined


def _module_collection_time(module: dict) -> str:
    from zoneinfo import ZoneInfo
    from vstacklens.reports.customer_format import local_time_text

    captured = module.get('completed_at') or module.get('started_at')
    return local_time_text(captured, timezone=ZoneInfo('Asia/Shanghai')) or '资料不足'


def _module_attention_objects(module: dict, refs: dict) -> list[dict]:
    """Preserve each exact source fact, including aggregates without object_id."""
    target = str(module.get("target_id"))
    result = []
    for index, check in enumerate(module.get("checks") or []):
        cid = str(check.get("check_id") or "")
        if cid.startswith("AVI-A5") or cid == "nsx.certificates":
            continue
        result.extend(_attention_objects(check.get("values") or {},
                      str(check.get("object_name") or module.get("target_name") or "未命名目标"), refs[(target, "check", index)]))
    for index, item in _inventory_entries(module):
        if item.get("object_type") in {"certificate", "ssl_profile", "health_monitor"}:
            continue
        values = item.get("values") or item
        result.extend(_attention_objects(values, _named(item, _named(values, "未命名对象")), refs[(target, "inventory", index)]))
    # Only byte-identical facts from the same original source are collapsed.
    # Records from different sources or collection times retain separate refs.
    return _unique(result)


def _brief_values(raw: dict) -> str:
    values = raw.get("values")
    if not isinstance(values, dict):
        return str(raw.get("summary") or _plain(values))
    labels = {**FIELD_NAMES, "product_version": "产品版本", "backup_enabled": "自动备份启用",
              "schedule_present": "备份计划存在", "actual_deployed_count": "实际管理节点数",
              "unresolved_count": "未处理告警", "total_read": "读取记录", "version": "版本",
              "selected_tenant": "所选租户", "automatic_backup_enabled": "自动备份启用",
              "configured_member_count": "配置成员数", "native_status": "原生状态"}
    items = []
    for key, value in values.items():
        if key in labels and value is not None and isinstance(value, (str, int, float, bool)):
            items.append(f"{labels[key]}：{_status_text(value) if key in {'state','status'} else _plain(value)}")
    summary = str(raw.get("summary") or "")
    detail = "；".join(items)
    return (summary + (" " + detail if detail and detail not in summary else "")) if summary else detail or "已读取配置或对象记录，完整字段见工程证据。"


def _alert_lifecycle(product: str, alert: dict) -> tuple[str, str]:
    """Display the saved native lifecycle without regrading its severity."""
    lifecycle = alarm_lifecycle_of(product, alert)
    return lifecycle, {"cleared": "已清除", "active": "活动", "dismissed": "已关闭提醒，恢复待确认"}.get(lifecycle, "状态待确认")


def _resource_samples(values: dict, owner: str, ref: str) -> list[list[str]]:
    """Keep every returned sample in the shared customer body, not just JSON."""
    rows = []
    for metric in values.get("metrics") or []:
        if not isinstance(metric, dict):
            continue
        from .customer_text import METRIC_NAMES
        metric_id = METRIC_NAMES.get(str(metric.get("metric_id")), "资源使用情况")
        unit = str(metric.get("unit") or "单位未采集")
        display_unit = {"PERCENT": "%", "BITS_PER_SECOND": "位/秒", "MILLISECONDS": "毫秒",
                        "METRIC_COUNT": "个", "PER_SECOND": "次/秒"}.get(unit.upper(), "单位未取得")
        requested = metric.get("requested_window") or {}
        returned = metric.get("returned_window") or {}
        window = f"查询时段：{requested.get('start', '未采集')} 至 {requested.get('stop', '未采集')}"
        if requested.get("step") is not None:
            window += f"；间隔 {requested['step']} 秒"
        if returned:
            window += f"；读数时段：{returned.get('start') or '未返回'} 至 {returned.get('stop') or '未返回'}"
        count = metric.get("returned_sample_count")
        missing = metric.get("missing_samples")
        window += f"；返回 {count if count is not None else '未采集'} 个读数；缺少 {missing if missing is not None else '未采集'} 个读数"
        if metric.get("rejected_samples"):
            window += f"；有 {metric['rejected_samples']} 个读数无效"
        if metric.get("complete") is not True:
            window += "，本时段读数不完整"
        samples = metric.get("samples") or []
        for sample in samples:
            if not isinstance(sample, dict):
                continue
            value = sample.get("value")
            measured = f"{value} {display_unit}" if value is not None else "未采集"
            rows.append([f"{owner}\n{metric_id}", measured,
                         f"采样：{sample.get('timestamp') or '未采集'}\n{window}", ref])
        if not samples:
            rows.append([f"{owner}\n{metric_id}", "未采集", window + "；没有可用读数，请在节点资源页面核对", ref])
    return rows


def _capacity_display(value: Any, unit: str) -> str:
    """Explicit SI kB and IEC KiB conversions; unknown units are not guessed."""
    factors = {"bytes": 1, "B": 1, "kilobytes": 1000, "kB": 1000,
               "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3}
    if value is None:
        return "未采集"
    if not isinstance(value, (int, float)) or isinstance(value, bool) or unit not in factors:
        return f"{value} {unit or '单位未返回'}（未换算）"
    size = value * factors[unit]
    suffix, divisor = ("GiB", 1024 ** 3) if abs(size) >= 1024 ** 3 else ("MiB", 1024 ** 2)
    return f"{size / divisor:.2f} {suffix}"


def _capacity_pair(used: Any, total: Any, unit: str) -> str:
    text = f"{_capacity_display(used, unit)} / {_capacity_display(total, unit)}"
    if isinstance(used, (int, float)) and not isinstance(used, bool) and isinstance(total, (int, float)) and not isinstance(total, bool) and total > 0:
        text += f"；使用率 {used / total * 100:.1f}%"
    return text


def _customer_next_step(raw: dict) -> str:
    saved = str(raw.get("recommendation") or "").strip()
    generic = {"", "结合设备页面与工程证据核对缺项、对象适用性及业务基线。", "结合管理页面核实缺失字段与业务基线。"}
    if saved not in generic:
        return saved
    if raw.get("status") == "permission_denied":
        return "请核对巡检账号是否具有此项读取权限。"
    if raw.get("status") == "collection_failed":
        return "请核对设备连接和账号授权后重新巡检。"
    cid = str(raw.get("check_id") or "")
    if cid in {"AVI-A3", "nsx.resources"}:
        return "请在节点资源页面核对 CPU、内存和各磁盘分区用量。"
    if cid in {"AVI-A7", "nsx.backup"}:
        return "核对该目标的备份计划及已有成功、失败结果，补齐未确认部分。"
    return "请在对应对象页面核对本条未取得的信息后重新巡检。"


def _inventory_entries(module: dict) -> list[tuple[Any, dict]]:
    value = module.get("inventory") or []
    if isinstance(value, list):
        return [(index, item) for index, item in enumerate(value) if isinstance(item, dict)]
    return [(key, item) for key, item in value.items() if isinstance(item, dict)] if isinstance(value, dict) else []


def _configuration_usage(values: dict) -> str:
    labels = {"management_portal": "管理门户", "management_portal_tls": "管理门户 TLS",
              "management_secure_channel": "管理安全通道", "virtual_service_certificate": "虚拟服务",
              "virtual_service_tls": "虚拟服务 TLS", "pool_tls": "后端池 TLS",
              "pool_health_monitor": "后端池健康检查", "portal_configuration": "管理门户",
              "secure_channel_configuration": "管理安全通道", "api": "管理 API",
              "management_cluster_api": "管理集群 API"}
    purposes = {}
    for usage in values.get("usages") or []:
        if isinstance(usage, dict):
            label = labels.get(str(usage.get("usage")), "其他用途")
            name = str(usage.get("source_name") or "")
            names = purposes.setdefault(label, [])
            if name and (label not in {"管理门户", "管理门户 TLS", "管理安全通道"} or name.casefold() != "default"):
                names.append(name)
    for usage in values.get("management_bindings") or []:
        purposes.setdefault(labels.get(str(usage), "管理接口"), [])
    for binding in values.get("bindings") or []:
        if isinstance(binding, dict):
            purposes.setdefault(labels.get(str(binding.get("usage")), "管理接口"), [])
    return "；".join(f"{label}：{'、'.join(_unique(names))}" if names else label for label, names in purposes.items()) or "用途待核对"


def _certificate_saved_status(check, value):
    """Use this certificate's saved grade; an unexpired native flag is not a pass."""
    saved = check.get('risk_assessment') or {}
    original = STATUS_NAMES.get(check.get('status'), '数据不足')
    if not saved:
        return original
    if saved.get('state') == 'insufficient':
        return '资料不足'
    identities = {str(value[key]).casefold() for key in ('id', 'uuid', 'certificate_id', 'certificate_sha256') if value.get(key)}
    for field in ('identity', 'x509_validity'):
        digest = (value.get(field) or {}).get('certificate_sha256')
        if digest:
            identities.add(str(digest).casefold())
    if str(check.get('check_id') or '').startswith('AVI-A5:') and check.get('object_id'):
        identities.add(str(check['object_id']).casefold())
    levels = [finding['level'] for finding in saved.get('findings') or []
              if str(finding.get('object_id') or '').casefold() in identities
              and finding.get('level') in {'P1', 'P2', 'P3'}]
    if levels:
        return min(levels) + ' · 需处理'
    if saved.get('state') == 'problem':
        from .check_policy import stamp
        expiry = ((value.get('x509_validity') or {}).get('expires_at') or value.get('expires_at')
                  or (value.get('metadata') or {}).get('not_after'))
        return '正常' if identities and stamp(expiry) else '资料不足'
    return original


def _certificate_rows(module: dict, refs: dict) -> tuple[list[list[str]], list[str]]:
    registry = {}
    target = str(module.get("target_id"))
    records = []
    for index, check in enumerate(module.get("checks") or []):
        cid = str(check.get("check_id") or "")
        if cid.startswith("AVI-A5:"):
            records.append((check.get("values") or {}, check, [refs[(target, "check", index)]]))
        elif cid == "nsx.certificates":
            for value in (check.get("values") or {}).get("certificates") or []:
                records.append((value, check, [refs[(target, "check", index)]]))
    for index, record in _inventory_entries(module):
        if record.get("object_type") == "certificate":
            records.append((record.get("values") or {}, {}, [refs[(target, "inventory", index)]]))
    all_refs = []
    for value, check, record_refs in records:
        if not isinstance(value, dict):
            continue
        identity = value.get("identity") or {}
        x509 = value.get("x509_validity") or {}
        digest = identity.get("certificate_sha256") or x509.get("certificate_sha256") or value.get("certificate_sha256")
        digest = str(digest or "").lower()
        trusted_digest = bool(re.fullmatch(r"[a-f0-9]{64}", digest))
        key = (target, str(value.get("tenant_id") or module.get("selected_tenant") or ""), digest if trusted_digest else str(value.get("uuid") or check.get("object_id") or len(registry)))
        record = registry.setdefault(key, {"names": [], "uses": [], "validity": [], "statuses": [], "refs": []})
        record["names"].append(str(value.get("name") or check.get("object_name") or "管理证书"))
        record["uses"].append(_configuration_usage(value))
        metadata = value.get("metadata") or {}
        expires = x509.get("expires_at") or value.get("expires_at") or metadata.get("not_after")
        def display_time(value):
            if not value: return "未采集"
            try:
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                if parsed.tzinfo is not None:
                    parsed = parsed.astimezone(timezone.utc)
                return parsed.strftime("%Y-%m-%d")
            except (ValueError, TypeError):
                pass
            return "未采集"
        record["validity"].append(display_time(expires))
        if check:
            record["statuses"].append(_certificate_saved_status(check, value))
        record["refs"].extend(record_refs); all_refs.extend(record_refs)
    rows = []
    for record in registry.values():
        statuses = _unique(record["statuses"])
        rows.append(["；".join(_unique(record["names"])), "；".join(_unique(record["uses"])),
                     "；".join(_unique(record["validity"])), " / ".join(statuses) if len(statuses) <= 1 else "状态记录有差异，需复核：" + " / ".join(statuses),
                     _refs_text(record["refs"])])
    return rows, _unique(all_refs)


def _empty_pool_scope(module: dict) -> bool:
    rows = [c for c in module.get("checks") or [] if c.get("check_id") == "AVI-C5"]
    return bool(rows) and all(c.get("status") == "not_deployed" and c.get("completeness") == "complete"
                              and c.get("sources") and (c.get("values") or {}).get("count") == 0
                              and all(s.get("read_completeness", "complete") == "complete" for s in c["sources"]) for c in rows)


def native_alert_table(module, refs):
    """Summarize display rows while every underlying alert remains indexed."""
    target = str(module.get("target_id"))
    groups = group_native_alerts(module)
    if not groups:
        checks = [check for check in module.get("checks") or []
                  if check.get("check_id") in {"nsx.alarms", "AVI-A4"}]
        complete = bool(checks) and all(check.get("completeness") == "complete" and
                    check.get("status") not in INVALID_STATUSES for check in checks)
        text = "未发现待解决的设备告警。" if complete else "未取得完整告警记录，请在告警页面核对。"
        return _table_view("设备自身告警", ["本次记录"], [[text]])
    rows = []
    evidence = []
    for group in groups:
        references = [refs[(target, "native_alert", ordinal)] for ordinal in group["ordinals"]]
        evidence.extend(references)
        state = {"active": "活动（待解决）", "cleared": "已清除",
                 "dismissed": "已关闭提醒，恢复情况待确认"}.get(group["lifecycle"], "尚未确认")
        rows.append([group["object"], group["type"], group["severity"], f"{group['count']} 条",
                     group["description"] + "\n状态：" + state + "\n最近发生：" + group["last_time"],
                     "、".join(references)])
    return {**_table_view(f"设备自身告警（{sum(g['count'] for g in groups)} 条，合并为 {len(groups)} 类）",
                         ["涉及对象", "告警类别", "设备级别", "数量", "说明与最近发生", "资料"],
                         rows, evidence, [1.2, 1.6, .7, .8, 2.4, .7]),
            "role": "native_alerts", "object_total": len(groups),
            "record_total": sum(group["count"] for group in groups)}


def _build_product_body(module: dict, engineering_rows: list[dict], refs: dict) -> dict:
    target = str(module.get("target_id"))
    scope = module_scope(module)
    checks = list(scoped_checks(module))
    inventory = _inventory_entries(module)
    inventory_by_id = {str(item.get("object_id") or item.get("uuid") or ""): item for _, item in inventory}
    normal, concerns, empty, object_rows, catalogs = [], [], [], [], []
    object_tables = []
    registration_rows = []
    attention_objects = _module_attention_objects(module, refs)
    used_refs, check_refs = [refs[(target, "module", 0)]], []
    catalog_groups: dict[tuple[str, str], dict] = {}
    for index, raw in enumerate(checks):
        ref = refs[(target, "check", index)]
        check_refs.append(ref); used_refs.append(ref)
        cid = str(raw.get("check_id") or "")
        values = raw.get("values") or {}
        status = str(raw.get("status") or "insufficient_data")
        title = re.sub(r"^[ABC]\d+\s*", "", str(raw.get("title") or cid or "检查记录"))
        obj = str(raw.get("object_name") or module.get("target_name") or "未命名目标")
        if cid.startswith("AVI-A5:") or cid == "nsx.certificates" and isinstance(values, dict) and values.get("certificates"):
            if status in {"abnormal", "attention"}:
                concerns.append({"title": title, "object": obj, "status": STATUS_NAMES[status],
                                 "observation": "证书有效期或原生状态需复核，具体日期与用途集中列于证书表。",
                                 "recommendation": "按证据核对证书对象、用途和采集时状态。", "evidence_ids": [ref]})
            continue
        if cid.startswith("AVI-C7:") and status in {"normal", "insufficient_data"}:
            item = inventory_by_id.get(str(raw.get("object_id") or ""), {})
            projected = item.get("values") or values
            state = projected.get("reference_state") or ("unreferenced_in_complete_selected_scope" if _empty_pool_scope(module) else "unknown_partial_scope")
            labels = {"referenced": "已用于当前业务", "unreferenced_in_complete_selected_scope": "本次读取的配置中未发现使用", "unknown_partial_scope": "使用情况尚待核对"}
            group = catalog_groups.setdefault(("健康检查配置", state), {"count": 0, "refs": [], "label": labels.get(state, labels["unknown_partial_scope"])})
            group["count"] += 1; group["refs"].append(ref)
            if state == "referenced":
                object_rows.append([obj, "健康检查配置", f"类型：{values.get('type', '未采集')}；目标端口：{values.get('monitor_port', '未采集')}。实际健康情况需在健康检查页面核对。", ref])
            continue
        if status == "not_deployed":
            if cid == "nsx.vcenter":
                registration_rows.append([title, "未登记", _brief_values(raw), ref])
                continue
            empty.append({"title": title, "evidence_ids": [ref]})
            continue
        if (cid in {"nsx.alarms", "AVI-A4"} and module.get("native_alerts")
                and raw.get("completeness") == "complete"
                and status not in {"collection_failed", "permission_denied", "unsupported", "cancelled"}):
            continue
        observation = _brief_values(raw)
        if cid == "AVI-A3" and isinstance(values, dict) and values.get("metrics") == []:
            observation = "未取得节点资源使用率，请在节点资源页面核对。"
            if values.get("partitions") is None:
                observation += " 各磁盘分区的使用情况待核对。"
        if cid == "AVI-A8":
            observation += " 本次远程日志来源只覆盖告警日志配置。"
        if cid == "AVI-A2:services" and isinstance(values, dict):
            states = values.get("native_state_counts") or {}
            observation = (f"已读取 {values.get('reported_count',len(values.get('services') or []))} 项管理服务；"
                           f"状态分布：{_plain(states)}。哪些服务需要运行尚待在管理服务页面核对。")
        if cid == "AVI-A2" and isinstance(values, dict):
            cluster = values.get("cluster") or {}
            state = (cluster.get("state") if isinstance(cluster, dict) else None) or values.get("cluster_state") or values.get("state") or values.get("status")
            observation = "管理集群状态：" + _status_text(state)
            if values.get("nodes_count") is not None:
                observation += f"；{values['nodes_count']} 个节点"
            observation += "。各服务状态另列。"
        if status == "normal":
            normal.append([title, obj, observation, ref])
        else:
            concerns.append({"title": title, "object": obj, "status": STATUS_NAMES.get(status, "数据不足"),
                             "observation": observation,
                             "recommendation": _customer_next_step(raw),
                             "evidence_ids": [ref]})
        if isinstance(values, dict):
            if cid == "AVI-A3" and values.get("metrics"):
                metric_rows = _resource_samples(values, obj, ref)
                if metric_rows:
                    object_tables.append(_table_view("Controller 资源采样", ["Controller / 指标", "采样值与单位", "采样时段", "证据"],
                                                     metric_rows, [ref], [1.8, 1.0, 3.1, 1.3]))
            services = values.get("services")
            if isinstance(services, list) and services and cid != "AVI-A2:services":
                rows = []
                for service in services:
                    if isinstance(service, dict):
                        if _attention_objects(service, _named(service, "未命名服务"), ref):
                            continue
                        rows.append([_named(service, "服务名称未返回"), _status_text(service.get("runtime_state") or service.get("state") or service.get("status")),
                                     _status_text(service.get("assessment") or "已读取"), ref])
                if rows:
                    object_tables.append(_table_view("管理服务读取摘要", ["服务", "读取状态", "说明", "证据"], rows, [ref], [1.5, 1, 1.5, 1]))
            for node in values.get("nodes") or []:
                if not isinstance(node, dict) or not any(k in node for k in ("mem_used", "mem_total", "cpu_cores", "file_systems")):
                    continue
                units = node.get("units") or {}
                unit = str(units.get("memory_disk_filesystems") or "")
                resources = [
                    f"CPU 核数 {node['cpu_cores']}" if node.get('cpu_cores') is not None else '',
                    '内存已用 / 总量 ' + _capacity_pair(node.get('mem_used'), node.get('mem_total'), unit),
                ]
                object_rows.append([str(module.get("target_name") or "管理设备"), "设备内部资源",
                                    '，'.join(filter(None, resources)), ref])
                disks = []
                for filesystem in node.get("file_systems") or []:
                    if isinstance(filesystem, dict):
                        disks.append([str(filesystem.get("mount") or filesystem.get("file_system") or "未命名分区"),
                                      _capacity_pair(filesystem.get('used'), filesystem.get('total', filesystem.get('size')), unit),
                                      ref])
                if disks:
                    object_tables.append(_table_view("设备内部分区", ["分区", "已用 / 总量 / 使用率", "资料"], disks, [1.2, 3.5, 1.3]))
            if cid == "nsx.security":
                known = {}
                for item in [*(values.get("referenced_groups") or []), *(values.get("service_definitions") or [])]:
                    if isinstance(item, dict):
                        for key in ("id", "path"):
                            if item.get(key):
                                known[str(item[key])] = _named(item, "引用对象")
                def names(items):
                    result = []
                    for item in items or []:
                        text = str(item)
                        last = text.rsplit("/", 1)[-1]
                        result.append("任意" if text == "ANY" else known.get(text) or known.get(last) or ("引用对象见证据" if re.fullmatch(r"[a-fA-F0-9-]{32,}", last) else last))
                    return "、".join(result) or "未采集"
                rules = []
                for policy in values.get("policies") or []:
                    if not isinstance(policy, dict):
                        continue
                    for rule in policy.get("rules") or []:
                        if isinstance(rule, dict):
                            rules.append([f"{_named(policy,'策略')}/{_named(rule,'规则')}",
                                          f"动作：{rule.get('action','未采集')}；" + ("需人工复核" if rule.get("manual_review") else "配置已读取"),
                                          f"源：{names(rule.get('source_groups'))}；目的：{names(rule.get('destination_groups'))}；服务：{names(rule.get('services'))}", ref])
                if rules:
                    object_tables.append(_table_view("安全规则配置与人工复核", ["策略 / 规则", "读取情况", "匹配对象", "证据"], rules, [ref], [1.8, 1.5, 2.5, 1]))
            elif cid in {"nsx.edge", "nsx.segments", "nsx.gateways", "nsx.nat"}:
                objects = []
                for key in ("nodes", "clusters", "segments", "gateways", "rules"):
                    for item in values.get(key) or []:
                        if isinstance(item, dict):
                            runtime = item.get("runtime") or {}
                            runtime = runtime if isinstance(runtime, dict) else {}
                            objects.append([_named(item, _named(item.get("deployment") or {}, "未命名业务对象")),
                                            _status_text(item.get("state") or item.get("status") or runtime.get("status") or runtime.get("node_status")),
                                            "配置与已有状态读取；不据此确认实际转发。", ref])
                if objects:
                    object_tables.append(_table_view(title + "对象", ["对象", "读取状态", "说明", "证据"], objects, [ref], [1.7, 1.3, 2.5, 1]))
    for index, item in inventory:
        ref = refs[(target, "inventory", index)]; used_refs.append(ref)
        kind = str(item.get("object_type") or "对象")
        values = item.get("values") or item
        if kind in {"certificate", "health_monitor"}:
            if kind == "health_monitor":
                state = values.get("reference_state") or ("unreferenced_in_complete_selected_scope" if _empty_pool_scope(module) else "unknown_partial_scope")
                group = catalog_groups.get(("健康检查配置", state))
                if group:
                    group["refs"].append(ref)
            continue
        if kind == "ssl_profile":
            state = values.get("reference_state") or "unknown_partial_scope"
            labels = {"referenced": "已用于当前配置", "unreferenced_in_complete_selected_scope": "本次读取的配置中未发现使用", "unknown_partial_scope": "使用情况尚待核对"}
            group = catalog_groups.setdefault(("TLS 配置", state), {"count": 0, "refs": [], "label": labels.get(state, labels["unknown_partial_scope"])})
            group["count"] += 1; group["refs"].append(ref)
            if state == "referenced":
                object_rows.append([_named(item, _named(values, "TLS 配置")), "已配置引用的 TLS 配置",
                                    _configuration_usage(values) + "；不据此确认实际 TLS 握手采用情况。", ref])
            continue
        if kind == "NSXClusterRoleConfiguration":
            continue
        labels = {"controller_node": "Controller节点", "cloud": "Cloud", "service_engine": "Service Engine", "service_engine_group": "SE组配置",
                  "virtual_service": "虚拟服务", "pool": "后端池", "backend_server": "后端服务器", "NSXManagerNode": "Manager节点", "NSXHostTransportNode": "主机接入对象"}
        name = _named(item, _named(values, "未命名对象"))
        state = values.get("state") or values.get("status") or values.get("runtime_state")
        if not state and isinstance(values.get("native_status"), dict):
            state = values["native_status"].get("state") or values["native_status"].get("status")
        config = values.get("configuration") or {}
        name = name if name != "未命名对象" else _named(config, "未命名对象")
        linked = [c for c in checks if c.get("object_id") and c.get("object_id") == item.get("object_id")]
        detail = _status_text(state) if state else '已读取'
        if scope is not None and kind == "cloud":
            detail = "已登记 Cloud"
        if any(c.get("status") == "abnormal" for c in linked):
            detail = "异常；" + detail
        object_rows.append([name, labels.get(kind, "已读取对象"), detail, ref])
    for (kind, state), group in catalog_groups.items():
        catalogs.append([kind, str(group["count"]), group["label"] + "；是否为系统预置项尚待核对。", refs[(target, "module", 0)]])
    certificate_rows, certificate_refs = _certificate_rows(module, refs)
    used_refs.extend(certificate_refs)
    alert_owner = [refs[(target, "check", i)] for i, c in enumerate(checks) if c.get("check_id") in {"nsx.alarms", "AVI-A4"}]
    cleared_alerts = []
    alarm_grades = saved_alarm_grades(module)
    for group in group_native_alerts(module):
        group_refs = [refs[(target, "native_alert", ordinal)] for ordinal in group["ordinals"]]
        used_refs.extend(group_refs)
        lifecycle = group["lifecycle"]
        lifecycle_text = {"cleared": "已清除", "active": "活动",
                          "dismissed": "已关闭提醒，恢复待确认"}.get(lifecycle, "状态待确认")
        severity = group["severity"]
        if alarm_grades is not None:
            levels = [alarm_grades.get(alarm_identity(module["native_alerts"][ordinal])) for ordinal in group["ordinals"]]
            severity = min((level for level in levels if level), default="未定级")
        if lifecycle == "cleared":
            cleared_alerts.append([group["object"], group["type"], severity, lifecycle_text,
                                   group["description"], "、".join(group_refs)])
            continue
        concerns.append({"title": "设备告警", "object": group["object"], "native_type": group["type"],
                         "status": severity + " · " + lifecycle_text,
                         "observation": group["description"],
                         "recommendation": "请在设备告警页面核对具体原因和涉及对象。",
                         "evidence_ids": [*group_refs, *alert_owner]})
    if object_rows:
        object_tables.insert(0, _table_view("已读取设备与对象", ["对象", "类别", "读取情况", "证据"], object_rows,
                                            [ref for row in object_rows for ref in row[-1].split("、")], [1.5, 1, 2.5, 1]))
    if attention_objects:
        notes_present = any(item['note'] for item in attention_objects)
        headers = ['对象', '原生读取状态', *(['适用性说明'] if notes_present else []), '证据']
        rows = [[item['object'], item['state'], *([item['note']] if notes_present else []), item['evidence_id']]
                for item in attention_objects]
        object_tables.insert(0, _table_view('需复核状态的具体对象', headers, rows,
                            [item['evidence_id'] for item in attention_objects], [1.7, 1.1, 2.7, 1] if notes_present else [1.7, 1.1, 1]))
    tables = []
    if concerns:
        tables.append(_table_view("异常与需复核事项", ["事项与对象", "读取结果与结论", "下一步核查", "证据"],
                                  [[f"{c['status']} · {c['title']}\n{c['object']}", c["observation"], c["recommendation"], _refs_text(c["evidence_ids"])] for c in concerns],
                                  [ref for c in concerns for ref in c["evidence_ids"]], [1.4, 2.8, 1.8, 1]))
    if normal:
        tables.append(_table_view("正常读取摘要", ["检查项", "对象", "读取值摘要", "证据"], normal,
                                  [row[-1] for row in normal], [1.4, 1.2, 3, 1]))
    if certificate_rows:
        tables.append(_table_view("证书有效期与用途", ["证书", "用途", "到期日", "状态", "证据"], certificate_rows,
                                  certificate_refs, [1.5, 1.7, 2.3, 0.7, 1.1]))
    tables.extend(object_tables)
    if registration_rows:
        tables.append(_table_view("管理登记与适用性", ["检查项", "原生状态", "已读记录", "证据"], registration_rows,
                                  [row[-1] for row in registration_rows], [1.5, 0.9, 3.2, 1.3]))
    if cleared_alerts:
        tables.append(_table_view("已清除告警历史", ["对象", "告警类型", "原生级别", "生命周期", "说明", "证据"],
                                  cleared_alerts, [row[-1] for row in cleared_alerts], [1.2, 1.6, .7, .8, 2.4, .7]))
    if module.get("native_alerts"):
        tables.append(native_alert_table(module, refs))
    if catalogs:
        tables.append(_table_view("配置目录汇总", ["目录", "数量", "适用范围", "证据"], catalogs,
                                  [row[-1] for row in catalogs], [1.3, 0.6, 3.5, 1]))
    conclusion = (f"{scope.label}：检查记录 {len(checks)} 条；需复核事项 {len(concerns)} 条"
                  + ("（含活动或状态未明的原生告警）" if any(_alert_lifecycle(str(module.get('product')), a)[0] != 'cleared' for a in module.get('native_alerts') or []) else "") + "。" if scope else
                  f"本次取得 {len(checks)} 项原始检查记录；正文集中展示需复核事项、正常读取摘要及现有对象。原生等级不换算为P级。")
    body = {"conclusion": conclusion,
            "concerns": concerns, "normal_rows": normal, "empty_business": empty,
            "empty_business_text": ("未部署：" + "、".join(dict.fromkeys(item["title"] for item in empty)) + "。") if empty else "",
            "tables": tables,
            "object_tables": object_tables, "configuration_catalogs": catalogs, "certificate_rows": certificate_rows,
            "limit_refs": [], "evidence_ids": _unique(used_refs), "check_evidence_ids": _unique(check_refs)}
    # Technical identifiers stay exact in the evidence payload; the customer
    # body uses its evidence reference when no readable alias was collected.
    for table in body["tables"]:
        for row in table["rows"]:
            row[:] = [_body_identifier(value) for value in row]
    for concern in body["concerns"]:
        for key in ("title", "object", "observation", "recommendation"):
            concern[key] = _body_identifier(concern[key])
    return body


def product_report_view(report: ReportData) -> dict:
    """Build one display contract consumed unchanged by HTML, Word and PDF."""
    from .customer_report import concrete_limits
    evidence = build_product_evidence(report)
    evidence_lookup = {(entry["target_id"], entry["kind"], entry["ordinal"]): entry["evidence_id"] for entry in evidence["record_index"]}
    modules, projected_refs, represented = _cluster_projection(_section_modules(report), evidence_lookup)
    observations, conflicts = deduplicate_observations(modules)
    sections = []
    for module in modules:
        checks = [c for c in observations if c.get("target_id") == module.get("target_id")]
        elsewhere = [c for c in observations if module.get("target_id") in c.get("affected_target_ids", []) and c.get("target_id") != module.get("target_id")]
        rows = []
        for check in checks:
            sources = check.get("sources") or []
            times = _unique([s.get("collected_at") for s in sources if s.get("collected_at")])
            basis = str(check.get("basis") or "未提供判断依据，仅展示读取值。")
            limits = [str(x) for x in check.get("limitations") or []]
            if check.get("conflict"):
                limits.append(check["conflict"])
            verification = str(check.get("verification") or "unverified")
            if check.get("status") == "normal" and verification not in VERIFIED_LEVELS:
                limits.append("读取值为正常；该能力尚未完成逐项现场验收，不计入已验证通过。")
            from vstacklens.products.customer_values import customer_product_values
            values = customer_product_values(deepcopy(check.get("values")))
            if isinstance(values, dict) and values.get("native_alerts") == module.get("native_alerts"):
                values.pop("native_alerts", None)
            rows.append({
                "title": str(check.get("title") or check.get("check_id") or "未命名检查"),
                "object": str(check.get("object_name") or check.get("object_id") or module.get("target_name") or "未记录对象"),
                "status": STATUS_NAMES.get(check.get("status"), "数据不足"),
                "value": _plain(values), "summary": str(check.get("summary") or ""),
                "time": "；".join(str(t) for t in times) or str(check.get("collected_at") or "未采集"),
                "source": "；".join(f"{s.get('method', 'GET')} {s.get('path', '')}" for s in sources) or "未采集",
                "version_basis": "；".join(str(s.get("version_basis") or "未记录") for s in sources) or "未记录",
                "basis": basis, "judgement": "NSX／AVI 原生告警" if "NATIVE" in str(check.get("judgement", "")).upper() else "程序判断／读取值",
                "native_severity": str(check.get("native_severity") or ""),
                "verification": VERIFY_NAMES.get(verification, verification),
                "completeness": EXECUTION_NAMES.get(check.get("completeness"), str(check.get("completeness") or "未记录")),
                "limits": "；".join(_unique(limits)),
                "recommendation": str(check.get("recommendation") or "按采集来源与设备页面核对；数据不足时补充证据。"),
                "impact": str(check.get("confirmed_impact") or check.get("impact") or "未确认业务影响"),
                "evidence_count": len(check["evidence_records"]),
            })
            rows[-1]["details"] = _check_details(rows[-1])
        native = []
        alarm_grades = saved_alarm_grades(module)
        alert_sources = _unique([s for c in module.get("checks") or []
                                 if c.get("check_id") in {"nsx.alarms", "AVI-A4"}
                                 for s in c.get("sources") or []])
        alert_origin = "；".join(f"{s.get('method', 'GET')} {s.get('path', '')}（采集 {s.get('collected_at', '未采集')}）" for s in alert_sources) or "来源未记录"
        for alert in module.get("native_alerts") or []:
            if alarm_grades is None:
                severity = str(alert.get("severity") or alert.get("level") or alert.get("native_severity") or "未采集")
            else:
                severity = (alarm_grades.get(alarm_identity(alert), "未定级")
                            if alarm_lifecycle_of(module["product"], alert) == "active" else "未定级")
            native.append({"object": str(alert.get("object_name") or alert.get("obj_name") or alert.get("node") or alert.get("node_id") or alert.get("entity_name") or alert.get("id") or "未记录对象"),
                           "severity": severity,
                           "status": str(alert.get("status") or alert.get("state") or "未采集"),
                           "time": "设备原始发生时间：" + str(alert.get("last_reported_time") or alert.get("last_occurrence_time") or alert.get("timestamp") or alert.get("time") or "未采集") + "\n" + alert_origin,
                           "description": str(alert.get("description") or alert.get("summary") or alert.get("message") or alert.get("reason") or "未采集"),
                           "recommendation": str(alert.get("recommendation") or alert.get("recommended_action_description") or alert.get("recommended_action") or "原生建议未采集")})
        body = _build_product_body(module, rows, projected_refs)
        aliases = represented[str(module["target_id"])]
        if len(aliases) > 1:
            originals = [entry for entry in evidence["record_index"] if entry["target_id"] in aliases]
            body["check_evidence_ids"] = [entry["evidence_id"] for entry in originals if entry["kind"] == "check"]
            body["evidence_ids"] = _unique([*body["evidence_ids"], *(entry["evidence_id"] for entry in originals)])
        body["limit_refs"] = []
        sections.append({"product": str(module.get("product")), "product_name": PRODUCT_NAMES.get(module.get("product"), str(module.get("product"))),
                         "target_id": str(module.get("target_id") or ""), "name": str(module.get("target_name") or "未命名目标"),
                         "address": str(module.get("target_address") or "未记录"), "version": str(module.get("version") or "未采集"),
                         "build": str(module.get("build") or "未采集"), "time": _module_collection_time(module),
                         "collection": EXECUTION_NAMES.get(module.get("collection_state"), str(module.get("collection_state") or "未记录")),
                         "analysis": EXECUTION_NAMES.get(module.get("analysis_state"), str(module.get("analysis_state") or "未记录")),
                         "delivery": ("报告编排时纳入本报告；最终格式交付状态见报告中心" if module.get("delivery_state") == "pending"
                                      else EXECUTION_NAMES.get(module.get("delivery_state"), str(module.get("delivery_state") or "未记录"))),
                         "limits": [*concrete_limits(module.get("limitations")),
                                    *(["同一设备重复登记时，检查结果集中显示，详细资料保留各次记录。"] if elsewhere else [])],
                         "checks": rows, "native_alerts": native,
                         "body": body,
                         "inventory": _inventory_rows(module.get("inventory")),
                         "errors": [_plain(x) for x in module.get("errors") or []]})
    summary = report.integration_summary or {}
    all_targets = _cluster_projection(report.product_modules)[0]
    targets = [{"product": m.get("product", ""), "product_name": PRODUCT_NAMES.get(m.get("product"), str(m.get("product"))),
                "target_id": str(m.get("target_id") or ""), "name": str(m.get("target_name") or "未命名目标"),
                "address": str(m.get("target_address") or "未记录"),
                "collection": EXECUTION_NAMES.get(m.get("collection_state"), str(m.get("collection_state") or "未记录")),
                "analysis": EXECUTION_NAMES.get(m.get("analysis_state"), str(m.get("analysis_state") or "未记录")),
                "delivery": "", "limits": ""}
               for m in all_targets]
    from .customer_report import target_presentation
    for target, module in zip(targets, all_targets):
        target['execution'], target['limits'] = target_presentation(module)
    site = _display_site(report.customer_info.site_name)
    result = {"title": report.report_info.report_title, "run_id": report.report_info.run_id,
            "customer": _display_customer(report.customer_info.customer_name), "site": site,
            "generated_at": report.report_info.generated_at,
            "has_vcenter": has_legacy_sections(report),
            "scope": "、".join(PRODUCT_NAMES.get(x, x) for x in report.selected_products),
            "targets": targets, "navigation": [f"{t['product_name']} 专项 {t['name']}" for t in targets],
            "sections": sections, "conflicts": conflicts,
            "summary": f"产品检查记录 {len(observations)} 条；已验证通过 {summary.get('verified_pass', 0)} 条。",
            "constraints": [],
            "evidence_filename": f"{PRODUCT_EVIDENCE_BASENAME}-{hashlib.sha256(_canonical_bytes(evidence)).hexdigest()[:12]}.json",
            "evidence_index": deepcopy(evidence["record_index"]),
            "limitations": [], "deduplication": ""}
    management = [module_scope(m) for m in modules]
    if management and all(management) and not has_legacy_sections(report):
        result["scope"] = "、".join(_unique([s.label for s in management]))
        result["summary"] = f"检查记录 {len(observations)} 条，详情见各产品专项。"
        result["deduplication"] = ""
        result["limitations"] = []
    result["coverage"] = validate_product_coverage(report, result, evidence)
    from .customer_report import enrich_product_view, target_table
    result = enrich_product_view(report, result, projected_refs, modules=modules)
    result['target_table'] = target_table(result['targets'])
    return result


def _inventory_rows(inventory: Any) -> list[dict]:
    if not inventory:
        return []
    entries = inventory.items() if isinstance(inventory, dict) else [("对象", inventory)]
    result = []
    for kind, value in entries:
        for item in value if isinstance(value, list) else [value]:
            result.extend({"kind": str(kind) + ("（续）" if index else ""), "detail": chunk}
                          for index, chunk in enumerate(_segments(_plain(item))))
    return result


def ensure_report_has_valid_data(report: ReportData) -> None:
    integrated = bool(report.product_modules or report.integration_summary or report.selected_products != ["vcenter"])
    if integrated and not report.integration_summary.get("valid_observations") and not report.integration_summary.get("legacy_present"):
        raise NoValidInspectionData("所选模块均未取得有效检查数据，禁止生成健康报告。")


def _display_customer(value):
    value = str(value or '').strip()
    return '' if value in {'未指定客户', '默认客户', 'Default Customer'} else value
