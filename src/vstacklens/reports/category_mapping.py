"""Pure local mapping from rule findings to customer report categories.

This module deliberately has no collector or database dependencies.  It is the
single place where the stable customer-facing P1/P2/P3 semantics live.  Rule
packs can remain fine grained; the report model is intentionally coarser.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from vstacklens.reports.customer_caliber import DENIED_RULES, INTERNAL_BRIDGE_RULES, object_key, rule_grade
from vstacklens.reports.rule_provenance import recorded_rule


@dataclass(frozen=True, slots=True)
class FindingCategoryDefinition:
    category_id: str
    title_zh: str
    section: str
    source_rule_ids: tuple[str, ...]
    priority: str = ""
    description_zh: str = ""
    impact_scope: str = ""
    potential_impact: str = ""
    remediation_zh: str = ""
    remediation_mode: str = "需评估"
    remediation_effort: str = "中"
    report_visible: bool = True


def _d(category_id: str, title: str, section: str, rules: Iterable[str], **kwargs: Any) -> FindingCategoryDefinition:
    return FindingCategoryDefinition(category_id, title, section, tuple(rules), **kwargs)


# The order follows the report sections and is also used for deterministic
# output.  Keep this table explicit: it is the reviewable contract between
# rule packs and customer reports.
_DEFINITIONS = [
    _d("VC-CONNECTIVITY", "vCenter 连通性", "vCenter", ["VSL-VC-001"]),
    _d("VC-LIFECYCLE", "vCenter 生命周期", "vCenter", ["VSL-VC-002"]),
    _d("VC-ALARMS", "vCenter 活动告警", "vCenter", ["VSL-VC-004"]),
    _d("VC-YELLOW-ALARMS", "vCenter 存在黄色活动告警", "vCenter", ["VSL-VC-016"]),
    _d("VC-CERTIFICATE", "vCenter 证书问题", "vCenter", ["VSL-VC-005"]),
    _d("VC-LICENSE", "vCenter License 状态", "vCenter", ["VSL-VC-006"]),
    _d("VC-TASK-BACKLOG", "vCenter 任务积压", "vCenter", ["VSL-VC-015"]),
    _d("VC-FILE-BACKUP", "vCenter 文件备份需要关注", "vCenter", ["VSL-VC-017"]),
    _d("VC-PARTITION", "vCenter 分区使用率过高", "vCenter", ["VSL-VC-018"]),
    _d("VC-AUTO-SERVICES", "vCenter 自动启动服务未运行", "vCenter", ["VSL-VC-019"]),
    _d("VC-STS-CERTIFICATE", "vCenter STS 签名证书有效期需关注", "vCenter", ["VSL-VC-020"]),
    _d("VC-TRUSTED-ROOT", "vCenter 可信根证书有效期需关注", "vCenter", ["VSL-VC-021"]),
    _d("CLUSTER-HA", "集群 HA 配置问题", "Cluster", ["VSL-CL-001"]),
    _d("CLUSTER-HA-ADMISSION-CONTROL", "集群 HA 准入控制问题", "Cluster", ["VSL-CL-002"]),
    _d("CLUSTER-DRS", "集群 DRS 配置问题", "Cluster", ["VSL-CL-003"]),
    _d("CLUSTER-DRS-AUTOMATION", "集群 DRS 自动化配置", "Cluster", ["VSL-CL-004"]),
    _d("CLUSTER-CPU", "集群 CPU 使用率问题", "Cluster", ["VSL-CL-005"]),
    _d("CLUSTER-ESXI-VERSION", "集群 ESXi 版本与构建号一致性", "Cluster", ["VSL-CL-006"]),
    _d("CLUSTER-EVC", "集群 EVC 配置", "Cluster", ["VSL-CL-007"]),
    _d("CLUSTER-HA-ISOLATION", "集群 HA 隔离响应", "Cluster", ["VSL-CL-009"]),
    _d("CLUSTER-CPU-CONSISTENCY", "集群 CPU 一致性", "Cluster", ["VSL-CL-010"]),
    _d("CLUSTER-MEMORY-CONSISTENCY", "集群内存一致性", "Cluster", ["VSL-CL-011"]),
    _d("CLUSTER-DRS-RULE", "集群 DRS 规则", "Cluster", ["VSL-CL-012"]),
    _d("CLUSTER-MAINTENANCE-MODE", "集群维护模式主机", "Cluster", ["VSL-CL-013"]),
    _d("CLUSTER-VMOTION-NETWORK", "集群 vMotion 网络", "Cluster", ["VSL-CL-016"]),
    _d("CLUSTER-HA-HEARTBEAT", "HA 心跳数据存储不足", "Cluster", ["VSL-CL-017"]),
    _d("CLUSTER-DRS-PLACEMENT", "虚拟机部署未满足 DRS 规则", "Cluster", ["VSL-CL-018"]),
    _d("CLUSTER-VMCP", "共享存储故障保护未开启", "Cluster", ["VSL-CL-019"]),
    _d("HOST-CONNECTION", "ESXi 主机连接状态", "Host", ["VSL-HOST-001"]),
    _d("HOST-MANAGEMENT-SERVICE", "ESXi 高权限管理服务开启", "Host", ["VSL-HOST-002", "VSL-HOST-016"]),
    _d("HOST-TIME-SYNC", "ESXi 时间同步问题", "Host", ["VSL-HOST-003"]),
    _d("HOST-CLOCK-OFFSET", "ESXi 主机时间偏差过大", "Host", ["VSL-HOST-028"]),
    _d("HOST-DNS", "ESXi 主机未配置 DNS", "Host", ["VSL-HOST-029"]),
    _d("HOST-UNPLANNED-REBOOT", "ESXi 主机近期发生非计划重启", "Host", ["VSL-HOST-030"]),
    _d("HOST-CPU", "ESXi CPU 使用率问题", "Host", ["VSL-HOST-005"]),
    _d("HOST-MEMORY", "ESXi 内存使用率问题", "Host", ["VSL-HOST-006"]),
    _d("HOST-CERTIFICATE", "ESXi 证书问题", "Host", ["VSL-HOST-008"]),
    _d("HOST-PNIC", "ESXi 物理网卡问题", "Host", ["VSL-HOST-019"]),
    _d("HOST-STORAGE-PATH", "ESXi 存储路径问题", "Host", ["VSL-HOST-020"]),
    _d("HOST-LICENSE", "ESXi License 状态", "Host", ["VSL-HOST-023"]),
    _d("HOST-HARDWARE-HEALTH", "ESXi 硬件健康问题", "Host", ["VSL-HOST-024"]),
    _d("HOST-RESOURCE-ALLOCATION", "ESXi 资源分配需要关注", "Host", ["VSL-HOST-026"]),
    _d("HOST-LIFECYCLE", "ESXi 版本支持期限需关注", "Host", ["VSL-HOST-027"]),
    _d("VM-SNAPSHOT", "虚拟机存在快照", "Virtual Machine", ["VSL-VM-001", "VSL-VM-007", "VSL-VM-022"]),
    _d("VM-CPU-READY", "虚拟机 CPU Ready 过高", "Virtual Machine", ["VSL-VM-004"]),
    _d("VM-MEMORY-PRESSURE", "虚拟机存在内存压力", "Virtual Machine", ["VSL-VM-005"]),
    _d("VM-CDROM", "虚拟机挂载 ISO 镜像", "Virtual Machine", ["VSL-VM-006"]),
    _d("VM-NONPERSISTENT-DISK", "虚拟机使用非持久化磁盘", "Virtual Machine", ["VSL-VM-009"]),
    _d("VM-RESOURCE-CONFIG", "虚拟机资源配置需要优化", "Virtual Machine", ["VSL-VM-010", "VSL-VM-011", "VSL-VM-012"]),
    _d("VM-NUMA-AFFINITY", "虚拟机配置 NUMA 节点亲和", "Virtual Machine", ["VSL-VM-013"]),
    _d("VM-NETWORK", "虚拟机网络问题", "Virtual Machine", ["VSL-VM-016"]),
    _d("VM-INVENTORY-STATE", "虚拟机不可访问或清单异常", "Virtual Machine", ["VSL-VM-017"]),
    _d("VM-LONG-POWERED-OFF", "存在关机的虚拟机", "Virtual Machine", ["VSL-VM-018"]),
    _d("VM-LOCAL-DATASTORE", "虚拟机运行在本地存储", "Virtual Machine", ["VSL-VM-023"]),
    _d("VM-GUEST-DISK", "虚拟机内磁盘剩余空间不足", "Virtual Machine", ["VSL-VM-025"]),
    _d("DS-CAPACITY", "Datastore 容量使用率过高", "Datastore", ["VSL-DS-001"]),
    _d("DS-ACCESSIBILITY", "Datastore 可访问性问题", "Datastore", ["VSL-DS-002"]),
    _d("DS-LATENCY", "数据存储平均延迟过高", "Datastore", ["VSL-DS-003"]),
    _d("DS-MOUNT", "Datastore 挂载状态问题", "Datastore", ["VSL-DS-006"]),
    _d("DS-MULTIPATH", "Datastore 多路径问题", "Datastore", ["VSL-DS-007"]),
    _d("DS-ACTIVE-PATH", "Datastore 活动路径问题", "Datastore", ["VSL-DS-008"]),
    _d("DS-THIN-OVERCOMMIT", "Datastore Thin Provisioning 超分", "Datastore", ["VSL-DS-013"]),
    _d("NET-PNIC-ERROR", "物理网卡错误", "Network", ["VSL-NET-003"]),
    _d("NET-VMK-MTU", "同集群 VMkernel 配置问题", "Network", ["VSL-NET-004"]),
    _d("NET-MGMT-REDUNDANCY", "主机交换机上联冗余不足", "Network", ["VSL-NET-016"]),
    _d("NET-DVS-MEMBER", "分布式交换机成员主机状态异常", "Network", ["VSL-NET-017"]),
    _d("NET-DVS-HEALTH", "分布式交换机健康检查发现配置不匹配", "Network", ["VSL-NET-018"]),
    _d("SEC-ADMIN-COUNT", "管理员账号数量需要关注", "Security", ["VSL-SEC-002"]),
    _d("SEC-PERMISSION-INHERITANCE", "权限继承配置需要关注", "Security", ["VSL-SEC-008"]),
    _d("VSAN-CLUSTER-HEALTH", "vSAN 集群健康状态", "vSAN", ["VSAN-01", "VSL-VSAN-01"]),
    _d("VSAN-DISK", "vSAN 磁盘与磁盘组", "vSAN", ["VSAN-02", "VSL-VSAN-02"]),
    _d("VSAN-OBJECT-HEALTH", "vSAN Object 健康状态", "vSAN", ["VSAN-03", "VSL-VSAN-03"]),
    _d("VSAN-OBJECT-VMDK", "vSAN Object / VMDK 状态", "vSAN", ["VSAN-04", "VSL-VSAN-04"]),
    _d("VSAN-RESYNC", "vSAN 重同步状态", "vSAN", ["VSAN-05", "VSL-VSAN-05"]),
    _d("VSAN-NETWORK", "vSAN 网络状态", "vSAN", ["VSAN-06", "VSL-VSAN-06"]),
    _d("VSAN-CAPACITY", "vSAN 容量使用率", "vSAN", ["VSAN-07", "VSL-VSAN-07"]),
    _d("VSAN-POLICY", "vSAN Storage Policy 合规性", "vSAN", ["VSAN-08", "VSL-VSAN-08"]),
]

CATEGORY_DEFINITIONS: dict[str, FindingCategoryDefinition] = {item.category_id: item for item in _DEFINITIONS}
RULE_TO_CATEGORY: dict[str, str] = {
    rule_id: item.category_id for item in _DEFINITIONS for rule_id in item.source_rule_ids
}
RULE_TO_CATEGORY["VSL-DS-020"] = "VSAN-CLUSTER-HEALTH"

HIDDEN_STANDARD_RULES = DENIED_RULES

PENDING_MAPPING_RULES = frozenset({"VSL-VM-021"})


@dataclass(slots=True)
class CategoryMappingResult:
    categories: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    hidden_findings: list[dict[str, Any]] = field(default_factory=list)
    unmapped_rules: list[str] = field(default_factory=list)
    pending_rules: list[str] = field(default_factory=lambda: sorted(PENDING_MAPPING_RULES))
    affected_object_summary: dict[str, int] = field(default_factory=dict)
    affected_object_occurrence_summary: dict[str, int] = field(default_factory=dict)
    risk_category_summary: dict[str, int] = field(default_factory=dict)
    internal_bridge_findings: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "categories": self.categories,
            "findings": self.findings,
            "hidden_findings": self.hidden_findings,
            "unmapped_rules": self.unmapped_rules,
            "pending_rules": self.pending_rules,
            "affected_object_summary": self.affected_object_summary,
            "affected_object_occurrence_summary": self.affected_object_occurrence_summary,
            "risk_category_summary": self.risk_category_summary,
            "internal_bridge_findings": self.internal_bridge_findings,
        }


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "enabled", "是", "异常"}
    return bool(value)


def _evidence(item: dict[str, Any]) -> dict[str, Any]:
    evidence = item.get("evidence")
    return evidence if isinstance(evidence, dict) else {}


def _lookup(item: dict[str, Any], *names: str) -> Any:
    evidence = _evidence(item)
    detail = evidence.get("observed_detail") if isinstance(evidence.get("observed_detail"), dict) else {}
    for name in names:
        if name in evidence:
            return evidence[name]
        if name in detail:
            return detail[name]
        if name in item and item[name] not in (None, ""):
            return item[name]
    return None


def _stable_object_key(item: dict[str, Any]) -> str:
    return object_key(item)[1]


def _is_cl007_applicable(item: dict[str, Any]) -> bool:
    explicit = _lookup(item, "applicable", "evc_applicable", "cross_generation_migration", "migration_need", "cpu_difference", "cpu_model_difference")
    # A positive finding without an applicability signal is not enough to
    # manufacture an EVC problem; this prevents the classic EVC false positive.
    return explicit is not None and _truthy(explicit)


def _cl009_priority(item: dict[str, Any], vsan_applicable: bool) -> str:
    explicit = _lookup(item, "vsan_cluster", "vsan_enabled", "is_vsan_cluster", "cluster_type")
    if isinstance(explicit, str):
        return "P1" if explicit.lower() in {"vsan", "vSAN".lower(), "true", "enabled", "osa", "esa"} else "P2"
    if explicit is not None:
        return "P1" if _truthy(explicit) else "P2"
    return "P1" if vsan_applicable else "P2"


def _resync_actionable(item: dict[str, Any]) -> bool:
    evidence = _evidence(item)
    count = _lookup(item, "totalObjectsToSync", "totalSyncingObjects", "syncingObjectCount", "resync_count", "object_count")
    markers = ("stalled", "stuck", "health", "availability", "api_error", "error", "inaccessible", "reduced")
    for key in markers:
        value = _lookup(item, key)
        if value in (None, "", 0, False):
            continue
        normalized = str(value).lower()
        if key == "health" and normalized in {"healthy", "ok", "normal", "healthyprogress", "progressing"}:
            continue
        if key != "health" and normalized in {"healthy", "ok", "normal", "false", "0"}:
            continue
        return True
    if isinstance(count, (int, float)):
        # Zero is a normal state.  A positive count is activity and requires
        # an abnormal/stalled marker before it becomes a customer Finding.
        return False
    # Without a count, only an explicit API/collection failure can become an
    # actionable data-gap signal; a missing value alone is not a fault.
    return any(_lookup(item, key) not in (None, "", False) for key in ("api_error", "collection_error", "unavailable"))


def _subreason(item: dict[str, Any]) -> str:
    from vstacklens.reports.customer_names import customer_issue_name
    rule_id = str(item.get("rule_id") or "")
    labels = {
        "VSL-VM-001": "超期快照",
        "VSL-VM-007": "快照链过深",
        "VSL-VM-022": "Consolidation Needed",
        "VSL-VM-010": "Reservation",
        "VSL-VM-011": "Limit",
        "VSL-VM-012": "vCPU 配置过大",
        "VSL-HOST-002": "SSH",
        "VSL-HOST-016": "ESXi Shell",
    }
    return labels.get(rule_id) or customer_issue_name(rule_id, item.get("title") or item.get("rule_name"))


def _lifecycle_members(findings, assets):
    """Project explicitly recorded version-group members as affected hosts."""
    from copy import deepcopy
    hosts = assets.get("HostSystem") or []
    for finding in findings:
        detail = finding.get("observed_detail") or (finding.get("evidence") or {}).get("observed_detail") or {}
        names = detail.get("lifecycle_host_names") if isinstance(detail,dict) else None
        if not isinstance(names,(list,tuple)) or not all(isinstance(name,str) and name.strip() for name in names):
            yield finding
            continue
        if finding.get("rule_id") != "VSL-HOST-027" or not names or not str(finding.get("object_key","")).startswith("esxi-lifecycle:"):
            yield finding
            continue
        for name in sorted(set(names)):
            candidates = [host for host in hosts if host.get("object_name") == name]
            row = deepcopy(finding)
            row["lifecycle_source_key"] = finding["object_key"]
            row["object_key"] = str(candidates[0]["object_key"]) if len(candidates)==1 else "lifecycle-host:"+str(finding["object_key"])+":"+name
            row["object_name"] = name
            summary=row.get("evidence_summary_zh")
            original_name=finding.get("object_name")
            if isinstance(summary,str) and original_name:
                version="ESXi "+str(detail.get("lifecycle_version") or "")
                row["evidence_summary_zh"]=name+"："+summary.replace(original_name,version,1)
            row["object_path"] = candidates[0].get("object_path","") if len(candidates)==1 else name
            yield row


def map_findings_to_categories(findings: Iterable[dict[str, Any]], *, vsan_applicable: bool = False, assets=None) -> CategoryMappingResult:
    """Map findings in one O(N) pass and deduplicate objects per category."""
    groups: OrderedDict[str, dict[str, Any]] = OrderedDict()
    mapped: list[dict[str, Any]] = []
    hidden: list[dict[str, Any]] = []
    unmapped: set[str] = set()
    bridges: list[dict[str, Any]] = []
    for original in _lifecycle_members(findings, assets or {}):
        item = dict(original)
        rule_id = str(item.get("rule_id") or "")
        # A captured per-test result is the source of the modern vSAN grade.
        # Saved bridge-only results still use their original report provenance.
        if rule_id in INTERNAL_BRIDGE_RULES and not (_lookup(item, "vsan_standard_health") or {}).get("issues"):
            item.update(report_status="INTERNAL_BRIDGE")
            bridges.append(item)
            continue
        declared = recorded_rule(item)
        item.setdefault("object_type", declared.get("object_type", ""))
        level = rule_grade(item)
        if rule_id in HIDDEN_STANDARD_RULES:
            item.update(report_status="SUPPRESSED", non_report_reason="已定不报")
            hidden.append(item)
            continue
        if level == "P4":
            item.update(report_status="P4_ONLY", non_report_reason="P4", risk_level=level)
            hidden.append(item)
            continue
        if rule_id in PENDING_MAPPING_RULES:
            item.update(report_mapping_status="REPORT_MAPPING_PENDING", report_status="NEEDS_REVIEW", non_report_reason="待映射")
            hidden.append(item)
            continue
        category_id = RULE_TO_CATEGORY.get(rule_id)
        if not category_id or level not in {"P1", "P2", "P3"}:
            unmapped.add(rule_id)
            item.update(report_status="NEEDS_REVIEW", non_report_reason="待映射")
            hidden.append(item)
            continue
        definition = CATEGORY_DEFINITIONS[category_id]
        priority = level
        enriched = dict(item)
        enriched.update({"category_id": category_id, "category_title": definition.title_zh, "risk_level": priority, "report_visible": True, "report_status": "REPORTED"})
        enriched["category_subreason"] = _subreason(item)
        mapped.append(enriched)
        group = groups.setdefault(category_id, {**asdict(definition), "source_rule_ids": list(definition.source_rule_ids), "priority": priority, "affected_objects": [], "subreasons": [], "evidence_items": [], "finding_count": 0, "evidence_item_count": 0, "affected_object_occurrence_count": 0, "_object_keys": set(), "_priorities": set()})
        group["_priorities"].add(priority)
        group["finding_count"] += 1
        group["evidence_item_count"] += 1
        group["affected_object_occurrence_count"] += 1
        if not group.get("description_zh"):
            group["description_zh"] = str(item.get("failed_summary") or item.get("summary") or item.get("evidence_summary_zh") or "")
        if not group.get("potential_impact"):
            group["potential_impact"] = str(item.get("business_impact") or item.get("technical_impact") or item.get("consequence") or "")
        if category_id == "VM-LOCAL-DATASTORE" and not group.get("remediation_zh"):
            group["remediation_zh"] = "结合业务用途、备份和故障恢复要求人工确认，不直接判定必须迁移。"
            group["remediation_mode"] = "需评估"
        elif not group.get("remediation_zh"):
            group["remediation_zh"] = str(item.get("recommended_action_zh") or item.get("remediation") or "")
        if item.get("remediation_effort"):
            group["remediation_effort"] = item.get("remediation_effort")
        if item.get("remediation_mode"):
            group["remediation_mode"] = item.get("remediation_mode")
        object_key = _stable_object_key(item)
        if object_key not in group["_object_keys"]:
            group["_object_keys"].add(object_key)
            group["affected_objects"].append({"object_key": object_key, "object_name": item.get("object_name", ""), "object_type": item.get("object_type", ""), "object_path": item.get("object_path", ""), "risk_level": priority})
        for obj in group["affected_objects"]:
            if obj["object_key"] == object_key and {"P1": 0, "P2": 1, "P3": 2}[priority] < {"P1": 0, "P2": 1, "P3": 2}[obj["risk_level"]]:
                obj["risk_level"] = priority
        reason = enriched["category_subreason"]
        if reason and reason not in group["subreasons"]:
            group["subreasons"].append(reason)
        object_remediation = str(item.get("recommended_action_zh") or item.get("remediation") or group.get("remediation_zh") or "")
        if str(item.get("object_name") or "").casefold().startswith(("vcls", "vcsa")):
            object_remediation = "系统组件需结合其用途和 VMware 基线人工确认，不直接套用普通业务虚拟机优化建议。"
        group["evidence_items"].append({"object_key": object_key, "object_name": item.get("object_name", ""), "object_type": item.get("object_type", ""), "rule_id": rule_id, "subreason": reason, "current_value": item.get("current_value"), "expected_value": item.get("expected_value"), "explanation": item.get("explanation_zh") or item.get("explanation", ""), "remediation": object_remediation})
    categories: list[dict[str, Any]] = []
    affected_occurrences = {"P1": 0, "P2": 0, "P3": 0}
    global_objects: dict[str, set[str]] = {"P1": set(), "P2": set(), "P3": set()}
    for group in groups.values():
        group.pop("_object_keys", None)
        priorities = group.pop("_priorities", set())
        # Each category counts once at its highest actual YAML result level.
        group["priority"] = min(priorities, key={"P1": 0, "P2": 1, "P3": 2}.__getitem__)
        group["risk_level"] = group["priority"]
        group["affected_object_count"] = len(group["affected_objects"])
        group["object_count"] = group["affected_object_count"]
        actual_rules = sorted({item["rule_id"] for item in group["evidence_items"]})
        group["matched_rule_ids"] = actual_rules
        from vstacklens.reports.customer_names import customer_issue_name
        specific = next(item for item in mapped if item["category_id"] == group["category_id"])
        group["title"] = customer_issue_name(actual_rules[0], specific.get("title") or group["title_zh"],
                                              category_title=group["title_zh"], source_rule_ids=actual_rules)
        if len(actual_rules) == 1 and actual_rules[0] == "VSL-VM-011":
            group["title"] = group["title"].replace("资源 Limit", "资源限制").replace("Limit", "资源限制")
        group["module_name"] = group["section"]
        categories.append(group)
        if group["priority"] in affected_occurrences:
            affected_occurrences[group["priority"]] += int(group.get("affected_object_occurrence_count", 0) or 0)
            for obj in group["affected_objects"]:
                global_objects[obj["risk_level"]].add((obj.get("object_type", ""), str(obj.get("object_key") or obj.get("object_name") or "")))
    categories.sort(key=lambda g: ({"P1": 0, "P2": 1, "P3": 2}.get(g["priority"], 9), g["category_id"]))
    summary = {"P1": sum(1 for g in categories if g["priority"] == "P1"), "P2": sum(1 for g in categories if g["priority"] == "P2"), "P3": sum(1 for g in categories if g["priority"] == "P3"), "P4": 0}
    affected = {level: len(keys) for level, keys in global_objects.items()}
    return CategoryMappingResult(categories, mapped, hidden, sorted(unmapped - {""}), sorted(PENDING_MAPPING_RULES), affected, affected_occurrences, summary, bridges)


class FindingCategoryMapper:
    """Small compatibility facade used by report builders and tests."""

    def map(self, findings: Iterable[dict[str, Any]], *, vsan_applicable: bool = False) -> CategoryMappingResult:
        return map_findings_to_categories(findings, vsan_applicable=vsan_applicable)

    __call__ = map


def category_catalog() -> list[dict[str, Any]]:
    return [asdict(item) for item in _DEFINITIONS]


def report_category_count() -> int:
    return len(_DEFINITIONS)
