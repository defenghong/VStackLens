"""Grade the observed configuration, including records from earlier collectors."""
from __future__ import annotations

from datetime import date
from hashlib import sha256
from math import isfinite

from vstacklens.deep.collection_window import instant


def numeric(value):
    return value if type(value) in {int, float} and isfinite(value) else None


def _at_least(value, low, medium, high):
    if value is None or value < low:
        return None
    return "P1" if value >= high else "P2" if value >= medium else "P3"


def _record(source, priority=None, *, item="", value=None, summary=None, complete=True, applicable=True):
    suffix = sha256(item.encode()).hexdigest()[:12] if item else "snapshot"
    record_id = f"{source.record_id}-grade-{suffix}"
    selector = dict(source.selector)
    if item:
        selector["scope_item"] = item
    return source.model_copy(update={
        "record_id": record_id, "raw_pointer": f"derived/{source.kind}.ndjson#{record_id}", "selector": selector,
        "value": source.value if value is None else value, "summary": source.summary if summary is None else summary,
        "window": source.window if complete else source.window.model_copy(update={"completeness": 0}),
        "finding": priority is not None,
        "metadata": {
            **source.metadata, "analysis_normalized": True, "input_pointers": [source.raw_pointer], "display_priority": priority,
            "not_applicable": not applicable, "coverage_complete": complete and source.metadata.get("coverage_complete", True),
        },
    })


def _capacity(source, threshold):
    percent = numeric(source.value)
    if percent is None or not 0 <= percent <= 100:
        return [_record(source, summary="数据存储使用率资料不足。", complete=False)]
    priority = _at_least(percent, threshold, 80, 90)
    return [_record(source, priority, summary=f"采集时数据存储使用率为 {percent:.2f}%。")]


def _thin_overcommit(source, threshold):
    ratio = numeric(source.value) if source.metadata.get("ratio_basis") == "committed_and_uncommitted" else None
    summary = f"采集时精简置备超配比例为 {ratio * 100:.2f}%。" if ratio is not None else "按已用与未提交空间计算超配的资料不足。"
    return [_record(source, "P3" if ratio is not None and ratio > threshold else None, complete=ratio is not None, summary=summary)]


def vm_resource_state(value):
    cpu_limit, memory_limit = (numeric(value.get(key)) for key in ("cpu_limit_mhz", "memory_limit_mb"))
    cpu, memory = (numeric(value.get(key)) for key in ("cpu_reservation_mhz", "memory_reservation_mb"))
    vcpus, configured = (numeric(value.get(key)) for key in ("vcpu_count", "memory_configured_mb"))
    shares = (value.get(key) for key in ("cpu_shares", "memory_shares"))
    return {
        "cpu_limit": cpu_limit >= 0 if cpu_limit is not None else None,
        "memory_limit": memory_limit >= 0 if memory_limit is not None else None,
        "custom_shares": any(isinstance(item, dict) and str(item.get("level") or "").casefold() == "custom" for item in shares),
        "cpu_reservation_high": False if cpu == 0 else cpu >= vcpus * 2000 if cpu is not None and vcpus and vcpus > 0 else None,
        "memory_reservation_high": False if memory == 0 else memory >= configured * 0.5 if memory is not None and configured and configured > 0 else None,
    }


def _vm_resources(source):
    value = source.value
    if not isinstance(value, dict):
        return None
    state = vm_resource_state(value)
    applicable = value.get("is_template") is not True
    priority = "P3" if applicable and any(state.values()) else None
    return [_record(source, priority, value={**value, "resource_state": state}, complete=None not in state.values(), applicable=applicable)]


def _certificate(source, limit):
    value = source.value
    days = numeric(value.get("days_remaining")) if isinstance(value, dict) else numeric(value) if source.unit == "day" else None
    end = value.get("not_after_utc") if isinstance(value, dict) else value
    captured = instant(source.collected_at_utc)
    if captured and end:
        if expires := instant(end):
            days = (expires - captured).days
        elif isinstance(end, str) and len(end) == 10:
            try:
                days = (date.fromisoformat(end) - captured.date()).days
            except ValueError:
                pass
    priority = ("P1" if days <= 30 else "P2") if days is not None and days <= limit else None
    summary = "证书到期时间资料不足。"
    if days is not None:
        summary = f"证书已过期 {abs(days):g} 天。" if days < 0 else f"证书剩余 {days:g} 天。"
    return [_record(source, priority, complete=days is not None, summary=summary)]


def _license(source, limit):
    value = source.value if isinstance(source.value, dict) else {}
    if "assignment_status" not in value:
        # The old portfolio did not identify the license actually assigned to an entity.
        return [_record(source, summary="保存的许可库存缺少实体分配关系与实际到期状态。", complete=False)]
    if value.get("assignment_status") == "unassigned":
        return [_record(source, "P1", summary="采集时未分配许可证。")]
    if value.get("assignment_status") != "assigned":
        return [_record(source, summary="许可证分配状态资料不足。", complete=False)]
    days = numeric(value.get("days_remaining")) if value.get("expiration_state") == "dated" else None
    evaluation = value.get("is_evaluation") is True
    permanent = source.entity.type == "vCenter" and value.get("expiration_state") == "perpetual"
    priority = "P1" if days is not None and days < 0 else "P2" if evaluation or (days is not None and days <= limit) else None
    if days is not None:
        summary = f"许可证已过期 {abs(days):g} 天。" if days < 0 else f"许可证剩余 {days:g} 天。"
    else:
        summary = "已取得永久许可依据。" if permanent else "许可证到期时间资料不足。"
    if evaluation:
        summary = "采集时使用评估许可。" + summary
    return [_record(source, priority, summary=summary, complete=days is not None or permanent)]


def _paths(source):
    value = source.value
    if not isinstance(value, dict) or not value.get("shared_scope_verified"):
        return None
    rows = []
    unknown = False
    for issue in value.get("issues") or ():
        usable = numeric(issue.get("usable_path_count"))
        failed = numeric(issue.get("failed_path_count"))
        missing = numeric(issue.get("unknown_path_count"))
        total = numeric(issue.get("path_count"))
        device = issue.get("device_properties") or {}
        name = device.get("canonicalName") or issue.get("lun_ref") or issue.get("device") or issue.get("canonical_name")
        if name is None or usable is None or (usable == 0 and not (missing == 0 and failed and failed == total)):
            unknown = True
            continue
        priority = "P1" if usable == 0 else "P2"
        summary = f"全部 {failed:g} 条路径断开。" if priority == "P1" else f"还有 {usable:g} 条可用路径，冗余已下降。"
        if missing:
            summary += f"另有 {missing:g} 条路径状态资料不足。"
        evidence = {"issues": [issue], "target_luns": [issue], "shared_scope_verified": True}
        rows.append(_record(source, priority, item=str(name), value=evidence, summary=summary, complete=missing == 0))
    if rows and unknown:
        rows.append(_record(source, item="未确认路径", summary="部分共享设备的可用路径数量资料不足。", complete=False))
    return rows or ([_record(source, complete=False)] if unknown else None)


def _sensors(source):
    value = source.value
    if not isinstance(value, dict) or not isinstance(value.get("issues"), list):
        return None
    if source.metadata.get("not_applicable"):
        return [_record(source, complete=False, summary="主机硬件传感器资料不足。")]
    rows = []
    for issue in value["issues"]:
        state = str(issue.get("status") or "").casefold()
        priority = {"red": "P2", "critical": "P2", "yellow": "P3", "warning": "P3", "degraded": "P3"}.get(state)
        name = str(issue.get("sensor") or "未记录名称的传感器")
        summary = f"传感器报告{'严重异常' if priority == 'P2' else '警告' if priority else '状态资料不足'}。"
        rows.append(_record(source, priority, item=name, value={"issues": [issue], "issue_count": 1}, summary=summary, complete=priority is not None))
    return rows or None


def _ha(source):
    value = source.value
    if not isinstance(value, dict) or "ha_enabled" not in value:
        return None
    enabled = value.get("ha_enabled")
    admission = value.get("admission_control")
    isolation = value.get("configured_isolation_response")
    if isolation is None and value.get("isolation_response_source") != "vSphere_default":
        isolation = value.get("effective_isolation_response")
    complete = enabled is False or (enabled is True and type(admission) is bool and bool(isolation))
    checks = (
        (enabled is False, "ha-disabled", "P2", "采集时未启用 HA。"),
        (enabled is True and admission is False, "admission-disabled", "P2", "采集时未启用 HA 准入控制。"),
        (enabled is True and str(isolation).casefold() in {"poweroff", "shutdown"}, "power-off", "P3", "采集时 HA 隔离响应配置为关机。"),
        (enabled is True and value.get("heartbeat_issue") is True, "heartbeat", "P3", "采集时手动指定的 HA 心跳数据存储少于 2 个。"),
    )
    rows = [_record(source, priority, item=key, summary=summary, complete=complete)
            for matched, key, priority, summary in checks if matched]
    return rows or [_record(source, complete=complete)]


def _drs(source):
    value = source.value
    if not isinstance(value, dict) or "enabled" not in value:
        return None
    enabled, mode = value.get("enabled"), value.get("automation")
    if enabled is False:
        return [_record(source, "P3", summary="采集时未启用 DRS。")]
    rows = []
    if enabled is True:
        if str(mode).casefold() == "manual":
            rows.append(_record(source, "P4", item="manual", summary="采集时 DRS 使用手动模式。"))
        disabled = numeric(value.get("disabled_rule_count"))
        if disabled and disabled > 0:
            rows.append(_record(source, "P3", item="disabled-rules", summary=f"采集时有 {disabled:g} 条 DRS 调度规则被禁用。", complete=bool(mode)))
    return rows or [_record(source, complete=enabled is True and bool(mode))]


def _evc(source):
    value = source.value
    if not isinstance(value, dict) or "evc_modes" not in value:
        return None
    enabled = value.get("evc_enabled")
    if source.entity.type != "ClusterComputeResource":
        # An aggregate list of different clusters does not establish within-cluster drift.
        return [_record(source, complete=False, applicable=not source.metadata.get("not_applicable"))]
    modes = value.get("host_evc_modes") or {}
    known = {mode for mode in modes.values() if mode is not None}
    if len(known) > 1:
        return [_record(source, "P3", summary="采集时同一集群的主机 EVC 模式不一致。", complete=None not in modes.values())]
    if enabled is False:
        return [_record(source, "P4", summary="采集时集群未启用 EVC。")]
    return [_record(source, complete=enabled is True and bool(modes) and None not in modes.values())]


def _uplinks(source):
    value = source.value
    if not isinstance(value, dict):
        return None
    rows = []
    for switch in value.get("single_or_zero_uplink_switches") or ():
        roles = set(switch.get("services") or ())
        storage = bool(roles & {"vsan", "iscsi", "nfs"})
        unknown = not roles and switch.get("vmkernel_in_use") is not False
        detail = {"single_or_zero_uplink_switches": [{**switch, "usage_unknown": unknown}],
                  "unwired_switches": value.get("unwired_switches", [])}
        rows.append(_record(
            source, "P2" if storage else "P3", item=str(switch.get("key") or switch.get("name") or "交换机"),
            value=detail,
        ))
    return rows or None


def _vsan_health(source):
    value = source.value
    if not isinstance(value, dict) or not isinstance(value.get("issues"), list):
        return None
    status_grades = {
        "red": "P1", "error": "P1", "critical": "P1", "unhealthy": "P1", "inaccessible": "P1",
        "yellow": "P2", "warning": "P2", "degraded": "P2", "noncompliant": "P2",
    }
    rows = []
    for issue in value["issues"]:
        grade = status_grades.get(str(issue.get("status") or "").casefold())
        name = str(issue.get("component") or issue.get("disk") or "")
        summary = f"采集时 vSAN 有 1 项{'严重异常' if grade == 'P1' else '警告' if grade else '状态资料不足'}。"
        rows.append(_record(source, grade, item=name, value={**value, "issues": [issue], "issue_count": 1},
                            summary=summary, complete=grade is not None and bool(name)))
    return rows or None


def configuration_grades(source, thresholds):
    rule = source.metadata.get("rule_id")
    value = source.value
    if rule in {"STO-DEEP-004", "VSAN-DEEP-001"}:
        policy = "TH-VSAN-CAPACITY-HIGH" if rule == "VSAN-DEEP-001" else "TH-DATASTORE-USED-PERCENT-HIGH"
        return _capacity(source, thresholds.get(policy).value)
    if rule == "STO-DEEP-005":
        return _thin_overcommit(source, thresholds.get("TH-THIN-PROVISION-RATIO").value)
    if rule == "SEC-DEEP-003":
        return _certificate(source, thresholds.get("TH-LIFECYCLE-EXPIRY-WINDOW").value)
    if rule == "SEC-DEEP-004":
        limit = next((item.value for item in thresholds.policies if item.id == "TH-LICENSE-EXPIRY-WINDOW"), 30)
        return _license(source, limit)
    if rule == "HARD-DEEP-003" and source.finding and isinstance(value, dict):
        upgrade_only = value.get("compatibility_scope") == "upgrade_target"
        return [_record(source, "P3" if upgrade_only else "P2")]
    if rule == "STO-DEEP-007" and source.finding and isinstance(value, dict):
        if value.get("state") == "host_mount_issue":
            accessible = value.get("summary_accessible") is True or value.get("accessible_mounted_host_count", 0) > 0
            return [_record(source, "P2", complete=accessible, summary="部分主机挂载无法访问数据存储。" + ("" if accessible else "整体访问状态资料不足。"))]
    if rule == "VSAN-DEEP-006" and source.finding and isinstance(value, dict):
        peak = numeric(value.get("max"))
        if peak is not None:
            grade = "P1" if peak >= 50 else "P2" if peak >= 20 else None
            return [_record(source, grade, summary=f"采集窗口内 vSAN 延迟最高为 {peak:.2f} 毫秒。")]
        return [_record(source, complete=False, summary="vSAN 延迟数值资料不足。")]
    projection = {
        "STO-DEEP-003": _paths, "HARD-DEEP-001": _sensors, "CL-DEEP-004": _ha,
        "CL-DEEP-005": _drs, "CL-DEEP-008": _evc, "NET-DEEP-003": _uplinks,
        "VSAN-DEEP-002": _vsan_health, "VSAN-DEEP-004": _vsan_health, "VM-DEEP-005": _vm_resources,
    }
    if rule in projection:
        return projection[rule](source)
    return None
