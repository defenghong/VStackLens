"""Describe saved observations using explicit units."""
import re
import math
METRICS = {
    "VSL-HOST-005": ("处理器使用率", "cpu_usage_avg", "%", 85),
    "VSL-HOST-006": ("内存使用率", "memory_usage_avg", "%", 85),
    "VSL-CL-005": ("集群处理器使用率", "cluster_cpu_usage_avg", "%", 80),
    "VSL-VM-004": ("处理器就绪率", "cpu_ready_percent", "%", 5),
    "VSL-VM-005": ("内存气球回收或交换量", "swap_or_balloon_mb", " MB", 512),
    "VSL-DS-001": ("数据存储使用率", "used_percent", "%", 75),
    "VSL-DS-003": ("数据存储平均延迟", "latency_avg_ms", " 毫秒", 20),
    "VSL-VC-005": ("证书剩余有效期", "certificate_days_remaining", " 天", 90),
    "VSL-HOST-008": ("证书剩余有效期", "host_certificate_days_remaining", " 天", 90),
    "VSL-DS-008": ("活动路径数量", "datastore_active_path_count", " 条", 2),
    "VSL-DS-007": ("异常存储路径数量", "datastore_multipath_issue_count", " 条", 0),
    "VSL-HOST-020": ("失效存储路径数量", "storage_path_dead_count", " 条", 0),
    "VSL-CL-012": ("停用的资源调度规则数量", "drs_disabled_rule_count", " 条", 0),
    "VSL-CL-013": ("维护模式主机数量", "maintenance_host_count", " 台", 0),
    "VSL-CL-016": ("缺少实时迁移网络的主机数量", "cluster_vmotion_missing_host_count", " 台", 0),
    "VSL-NET-003": ("物理网卡错误计数", "pnic_error_count", " 次", 0),
    "VSL-DS-013": ("精简置备超配比例", "thin_provisioning_overcommit_ratio", "%", 150),
}
def number(value):
    if isinstance(value, bool):
        return None
    try:
        result=float(value)
    except (TypeError, ValueError):
        return None
    return result if math.isfinite(result) else None

DEFAULT_COMPARATORS = {
    "VSL-VC-005": ">",
    "VSL-HOST-008": ">",
    "VSL-DS-008": ">=",
    "VSL-DS-013": "<=",
}
PARAMETER_NAMES = {
    "VSL-VC-005": "certificate_warning_days",
    "VSL-HOST-008": "host_certificate_warning_days",
    "VSL-DS-008": "min_datastore_active_paths",
    "VSL-DS-013": "max_thin_overcommit_ratio",
}


def describe(source, properties, *, current_fallback=None):
    """Format a saved value and its captured threshold without evaluating it."""
    rule_id = source.get("rule_id")
    spec = METRICS.get(rule_id)
    if spec is None:
        return None
    label, field, unit, default = spec
    evidence = source.get("evidence") or {}
    detail = source.get("observed_detail") or evidence.get("observed_detail") or {}
    value = None
    for candidate in (source.get("current_value"), detail.get(field), properties.get(field)):
        value = number(candidate)
        if value is not None:
            break

    match = re.fullmatch(
        r"\s*(?:(>=|<=|>|<)\s*)?(-?\d+(?:\.\d+)?)\s*",
        str(source.get("expected_value") or ""),
    )
    threshold = float(match[2]) if match else default
    snapshot = source.get("rule_snapshot") or evidence.get("rule_snapshot") or {}
    parameters = snapshot.get("parameters") or evidence.get("parameters") or {}
    captured = number(parameters.get(PARAMETER_NAMES.get(rule_id)))
    if captured is not None:
        threshold = captured

    if value is None:
        current = current_fallback or label + "资料不足"
    else:
        precision = ".1f" if unit == "%" else ".2f"
        display = format(value, precision).rstrip("0").rstrip(".")
        current = label + " " + display + unit

    operator = match[1] if match and match[1] else DEFAULT_COMPARATORS.get(rule_id, "<")
    direction = {">": "应高于", ">=": "应至少为", "<=": "应不超过", "<": "应低于"}[operator]
    if threshold == 0:
        direction = "应为"
    return current, f"{label}{direction} {threshold:g}{unit}。"
