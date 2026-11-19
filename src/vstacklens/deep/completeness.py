from __future__ import annotations

from datetime import datetime
from typing import Any

from vstacklens.deep.contracts import DatasetRecord, DeepDataset, DeepRuleDefinition
from vstacklens.deep.customer_text import display_time, chinese_text
from vstacklens.deep.historical_analysis import saved_event_samples


REASONS = {
    "total_size_limit": "日志总量达到上限", "total_size_limit_reached": "日志总量达到上限，未继续读取",
    "file_size_limit": "单文件读取量达到上限", "file_count_limit": "日志文件数量达到上限",
    "line_count_limit": "日志行数达到上限", "line_character_limit": "单行长度达到上限",
    "credentials_required": "需要 ESXi 账号", "missing_credentials": "需要 ESXi 账号",
    "interface_unavailable": "接口未提供可用日志", "unsupported": "接口不支持",
    "permission_denied": "读取权限不足", "NoPermission": "读取权限不足",
    "timeout": "读取超时", "not_attempted": "未尝试此来源",
    "empty": "接口返回无内容", "no_logs": "接口返回无日志",
    "SSLCertVerificationError": "连接证书校验失败，本次未取得性能样本",
    "event_count_limit": "事件数量达到上限", "event_pagination_no_progress": "事件分页未取得新记录",
    "event_manager_unavailable": "事件接口不可用", "read_error": "接口读取失败",
    "history_decode_gap": "部分历史记录无法读取，已按取得的记录分析",
    "history_recovery_query_limit": "部分历史范围未能核对，已保留取得的记录",
}

STOP_ACTIONS = {
    "memory_limit_exceeded": "建议关闭暂时不用的程序后重新巡检。",
    "cpu_limit_exceeded": "建议在本机较空闲时重新巡检。",
    "budget_exceeded": "建议预留更长的运行时间后重新巡检。",
    "cancelled": "需要补齐时可重新巡检。",
}


def stop_cause(value: Any) -> str | None:
    text = str(value or "").strip()
    if text in STOP_ACTIONS:
        return text
    if text in {"time_limit", "达到耗时保护线", "skipped_budget"}:
        return "budget_exceeded"
    if text in {"cancelled_before_event_query", "cancelled_during_event_query", "skipped_cancelled"}:
        return "cancelled"
    return {"达到内存保护线": "memory_limit_exceeded", "达到 CPU 保护线": "cpu_limit_exceeded"}.get(text)


def stopped_text(cause: str, *, has_data: bool = False, started: bool = False, item: str = "该项资料") -> str:
    subject = "用户停止采集" if cause == "cancelled" else "本次采集停止"
    if has_data:
        prefix = f"{subject}，已保留读取到的资料。"
    elif started:
        prefix = f"{subject}，未取得可用资料。"
    else:
        prefix = f"{subject}，未开始读取，{item}未取得。"
    return prefix + STOP_ACTIONS[cause]


def reason_text(value: Any, *, has_data: bool = False) -> str:
    text = str(value or "").strip()
    if cause := stop_cause(text):
        return stopped_text(cause, has_data=has_data)
    if text in REASONS:
        return REASONS[text]
    if "no matching diagnostic log descriptor" in text:
        return "接口未返回对应日志名称"
    if "credentials" in text.lower():
        return "需要 ESXi 账号"
    if "permission" in text.lower() or "privilege" in text.lower():
        return "读取权限不足"
    if "timeout" in text.lower() or "timed out" in text.lower():
        return "读取超时"
    if "size_limit" in text:
        return "日志读取量达到上限"
    if "not_attempted" in text or "skipped" in text:
        return "未尝试此来源"
    return "接口未取得可回查内容，具体错误保留在内部诊断中"


def _instant(value: Any) -> datetime | None:
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result if result.tzinfo else None
    except (ValueError, TypeError):
        return None


def _row(title: str, object_name: str, status: str, times: list[Any], reasons: list[str], **details) -> dict:
    stamps = [stamp for value in times if (stamp := _instant(value)) is not None]
    first, last = (min(stamps), max(stamps)) if stamps else (None, None)
    return {
        "data_type": chinese_text(title), "object": object_name, "status": status,
        "actual_start": display_time(first.isoformat() if first else None),
        "actual_end": display_time(last.isoformat() if last else None),
        "duration_seconds": (last - first).total_seconds() if first and last else None,
        "reason": chinese_text("；".join(dict.fromkeys(reasons))), **details,
    }


def _event_row(dataset: DeepDataset) -> dict:
    samples = saved_event_samples(dataset)
    history = next((item for item in reversed(dataset.collection_log) if item.get("action") == "event.history"), {})
    actual = [history.get("actual_start"), history.get("actual_end")]
    read_range_known = all(_instant(value) is not None for value in actual)
    times = actual if read_range_known else [*actual, *(item.get("timestamp") for item in samples)]
    has_data = bool(samples) or read_range_known
    reasons = []
    if not (dataset.raw_events or dataset.event_analysis_inputs or read_range_known) and history.get("status") != "not_requested":
        reasons.append("旧数据集未保存原始事件全集，仅可回查已保存样本，不能恢复未保存的事件")
    if history.get("degraded") or history.get("status") in {"degraded", "partial", "failed", "error", "not_requested"}:
        reason = history.get("reason")
        reasons.append(reason_text(reason, has_data=has_data) if reason else "事件历史未完整取得")
    unknown_times = history.get("time_unknown_event_count")
    if unknown_times is None:
        unknown_times = sum(_instant(item.get("timestamp")) is None for item in samples)
    if unknown_times:
        reasons.append(f"{unknown_times} 条事件的时间无法判定，不能证明完整的时间覆盖")
    complete = bool(dataset.raw_events or dataset.event_analysis_inputs or read_range_known) and not reasons
    if not has_data:
        reasons.append("未取得带时间和对象的可回查事件")
    return _row(
        "vCenter 事件", "vCenter", "完整" if complete else "部分" if has_data else "资料不足",
        times, reasons or ["起止为实际读取到的事件时间，表示所见范围"],
        saved_event_count=len(samples), interface_read_count=history.get("record_count"),
        continuous_coverage=False,
    )


def _log_rows(dataset: DeepDataset) -> list[dict]:
    from vstacklens.deep.log_periods import build_log_period_rows
    return build_log_period_rows(dataset)


def _performance_rows(dataset: DeepDataset) -> list[dict]:
    performance = [record for record in dataset.records if record.kind == "perf" and not record.metadata.get("analysis_normalized")]
    vsan = [record for record in performance if str(record.selector.get("family", "")).startswith("vsan")
            or str(record.selector.get("counter", "")).startswith("vsan")]
    generic = [record for record in performance if record not in vsan]
    rows = []
    for name, records in (("性能", generic), ("vSAN 性能", vsan)):
        actions = {"vsan.performance"} if name == "vSAN 性能" else {"performance.daily", "performance.enhanced"}
        matching = [item for item in dataset.collection_log if item.get("action") in actions and item.get("reason")]
        reasons = [reason_text(item["reason"], has_data=bool(records)) for item in matching if not records or stop_cause(item["reason"])]
        if not records:
            reasons.append("未取得可计算的性能样本")
        if any(record.window.completeness < 1 for record in records):
            reasons.append("部分性能序列存在缺样，按实际样本计算")
        if any(record.selector.get("counter") == "cpu.ready" and not record.metadata.get("vcpu_count")
               and not record.metadata.get("per_vcpu_normalized") for record in records):
            reasons.append("CPU 调度等待缺少虚拟 CPU 分母，累计值不能直接判断虚拟机异常")
        prefix = "vsan.perf" if name == "vSAN 性能" else "enhanced.perf"
        caps = [item for item in dataset.capability.capabilities if item.id.startswith(prefix)]
        if any(item.status != "AVAILABLE" for item in caps):
            reasons.append("部分计数器或对象不可用，不能由其他对象的样本推断正常")
        rows.append(_row(
            name, "本次环境", "资料不足" if not records else "部分" if reasons else "完整",
            [stamp for record in records for stamp in (record.window.start, record.window.end)],
            reasons or ["显示各序列实际采样范围的外沿，不代表所有对象具有相同时段"],
            series_count=len(records), sample_count=sum(record.window.sample_count for record in records),
            object_ranges=[{"object": record.entity.display_ref or record.entity.stable_id,
                            "counter": record.selector.get("counter"),
                            "start": display_time(record.window.start), "end": display_time(record.window.end),
                            "sample_count": record.window.sample_count} for record in records],
        ))
    return rows


def build_completeness(
    dataset: DeepDataset, rules: tuple[DeepRuleDefinition, ...], *, analysis_records: list[DatasetRecord] | None = None,
) -> list[dict[str, Any]]:
    inspection_ids = {record.dataset_id for record in dataset.records} | {dataset.dataset_id}
    required = max((rule.minimum_evidence for rule in rules if rule.analysis_kind == "trend"), default=3)
    hardware = [record for record in dataset.records if record.kind == "hardware"]
    hardware_hosts = {record.entity.stable_id for record in hardware if "HostSystem" in record.entity.type}
    expected_hosts = dataset.manifest.scope.get("hosts", 0)
    hardware_gaps = (
        len(hardware_hosts) < expected_hosts
        or any(record.window.completeness < 1 or record.metadata.get("coverage_complete") is False for record in hardware)
        or any(item.id.startswith("hardware.") and item.status not in {"AVAILABLE", "NOT_APPLICABLE"}
               for item in dataset.capability.capabilities)
    )
    rows = [_event_row(dataset), *_log_rows(dataset), *_performance_rows(dataset)]
    for rule_id, name, reason in (
        ("STO-DEEP-003", "共享块存储识别", "未取得设备类型、本地属性或共享 VMFS/RDM 证据，不能确认共享设备范围"),
        ("VM-DEEP-004", "虚拟硬件基线", "未取得当前主机推荐版本或环境最低版本，不能按多数版本判断"),
    ):
        records = [record for record in analysis_records or dataset.records if record.metadata.get("rule_id") == rule_id]
        missing = [record for record in records if record.window.completeness == 0 or record.metadata.get("coverage_complete") is False]
        rows.append(_row(
            name, "本次环境", "资料不足" if not records or len(missing) == len(records) else "部分" if missing else "完整",
            [record.collected_at_utc for record in records],
            [f"{len(missing)}/{len(records)} 个对象尚缺必要证据。{reason}" if missing or not records
             else "已取得适用范围与配置基线；仅代表采集快照"],
        ))
    rows.append(_row(
        "历史巡检", "同一环境", "资料不足" if len(inspection_ids) < required else "完整",
        [record.collected_at_utc for record in dataset.records],
        [f"只有 {len(inspection_ids)} 次可回查巡检，趋势需要至少 {required} 次；各指标仍需单独满足对象和证据门槛"],
        inspection_count=len(inspection_ids), required_inspection_count=required,
    ))
    rows.append(_row(
        "硬件", "本次主机", "资料不足" if not hardware else "部分" if hardware_gaps else "完整",
        [record.collected_at_utc for record in hardware],
        [f"通过 VMware 字段取得 {len(hardware_hosts)}/{expected_hosts} 台主机的硬件材料；时间为采集快照，不能代替故障时日志",
         *( ["部分主机或字段未取得，不能判为正常"] if hardware_gaps else [])],
        record_count=len(hardware),
    ))
    for category in ("交换机内部日志", "iDRAC/iLO 内部日志", "存储阵列内部日志", "客户机内部日志"):
        rows.append(_row(category, "外部设备或客户机", "不在本次范围", [], ["本次 VMware 只读采集本来不读取此类内部材料"]))
    return rows
