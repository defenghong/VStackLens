"""Customer-readable current-file coverage; short retention is not a finding."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime

from vstacklens.deep.customer_text import chinese_text, display_time
from vstacklens.deep.identity import canonical_type, normalize_host_entities
from vstacklens.deep.logs import parse_log_line_timestamp


HOST_CATEGORIES = ("vmkernel", "ha", "hostd", "vpxa", "vobd", "syslog", "vmkwarning")
LABELS = {"direct": "直连", "vcenter": "经vCenter", "midstream_fallback": "中途回退", "not_attempted": "未尝试"}
COMPLETE = "已读完主机当前保留的全部内容"


def _time(value):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result if result.tzinfo else None
    except (TypeError, ValueError):
        return None


def _read_complete(record):
    meta = record.metadata
    if "read_complete" in meta:
        return meta["read_complete"] is True
    if meta.get("truncated") or meta.get("pagination_complete") is not True:
        return False
    if meta.get("requested_log_days"):
        return meta.get("time_window_status") in {"complete_reached_file_start", "complete_no_log_rows"}
    return True


def _route(record):
    if record.metadata.get("source_route"):
        return record.metadata["source_route"]
    if record.source.api == "DirectESXi.credentials":
        return "not_attempted"
    if "DirectESXi" in record.source.api or "HTTPS" in record.source.api:
        return "direct"
    if "DiagnosticManager" in record.source.api or "PowerCLI" in record.source.api:
        return "vcenter"
    return "not_attempted"


def _times(record):
    meta = record.metadata
    if meta.get("window_start") and meta.get("window_end"):
        return [_time(meta["window_start"]), _time(meta["window_end"])]
    if meta.get("time_source") == "line_timestamp" or (
        meta.get("selection_mode") == "streamed_signals" and (meta.get("ordinary_line_count") or record.window.sample_count)
    ):
        return [_time(record.window.start), _time(record.window.end)]
    if isinstance(record.value, dict):
        return [parse_log_line_timestamp(str(line)) for line in record.value.get("lines") or []]
    return []


def _reason(record):
    from vstacklens.deep.completeness import reason_text, stopped_text
    payload = record.value if isinstance(record.value, dict) else {}
    reason = record.metadata.get("stop_reason") or payload.get("reason") or record.metadata.get("source_status")
    status = record.metadata.get("log_status") or payload.get("status")
    if cause := _stop_cause(record):
        return stopped_text(cause, has_data=_has_log_material(record), started=bool(record.metadata.get("page_count")))
    if record.metadata.get("truncation_reasons"):
        return "旧采集：" + "、".join(reason_text(value) for value in record.metadata["truncation_reasons"]) + "，未证明当前文件已读完"
    if status in {"ok", "partial", "empty"}:
        return "已取得部分材料，但旧记录未证明当前文件全部读完"
    if reason and any("\u3400" <= char <= "\u9fff" for char in str(reason)):
        return chinese_text(str(reason))
    return reason_text(reason or status)


def _stop_cause(record):
    from vstacklens.deep.completeness import stop_cause

    payload = record.value if isinstance(record.value, dict) else {}
    meta = record.metadata
    candidates = (
        meta.get("stop_reason"), payload.get("reason"), meta.get("source_status"),
        meta.get("log_status"), payload.get("status"), *(meta.get("truncation_reasons") or []),
    )
    return next((cause for value in candidates if (cause := stop_cause(value))), None)


def _has_log_material(record):
    payload = record.value if isinstance(record.value, dict) else {}
    return bool(
        payload.get("lines") or record.metadata.get("analysis_rows")
        or record.metadata.get("scanned_line_count") or record.metadata.get("source_bytes_read")
        or any(stamp is not None for stamp in _times(record))
    )


def _unread_groups(groups):
    interrupted = defaultdict(list)
    for key, records in groups.items():
        if not records:
            continue
        causes = {_stop_cause(record) for record in records}
        if len(causes) != 1 or None in causes:
            continue
        if any(_read_complete(record) or _has_log_material(record) or record.metadata.get("page_count") for record in records):
            continue
        interrupted[causes.pop()].append(key)
    return {cause: keys for cause, keys in interrupted.items() if len(keys) > 1}


def build_log_period_rows(dataset):
    from vstacklens.deep.completeness import stopped_text

    dataset = normalize_host_entities(dataset)
    groups, entities = defaultdict(list), {}
    for record in dataset.records:
        if canonical_type(record.entity.type) == "HostSystem":
            entities[record.entity.stable_id] = record.entity
        if record.kind == "log":
            category = record.selector.get("category") or record.metadata.get("log_category") or "未知类别"
            category = "ha" if category == "fdm" else category
            groups[(record.entity.stable_id, category)].append(record)
    for identifier in entities:
        for category in HOST_CATEGORIES:
            groups.setdefault((identifier, category), [])
    log_meta = next((item for item in reversed(dataset.collection_log) if item.get("action") == "logs.history"), {})
    checks = {str(item.get("host", "")).casefold(): item for item in log_meta.get("preflight", [])}
    stopped = any(item.get("status") in {"cancelled", "skipped_cancelled"} or item.get("reason") == "cancelled"
                  for item in dataset.collection_log)
    interrupted = _unread_groups(groups)
    grouped_keys = {key for keys in interrupted.values() for key in keys}
    result = []
    for (identifier, category), records in sorted(groups.items(), key=lambda item: str(item[0])):
        if category == "vsan" or (identifier, category) in grouped_keys:
            continue
        name = entities[identifier].display_ref if identifier in entities else records[0].entity.display_ref
        check = checks.get(name.casefold(), {})
        complete = any(_read_complete(record) for record in records)
        preferred = next((record for record in reversed(records) if _read_complete(record)), records[-1] if records else None)
        route = _route(preferred) if preferred else "not_attempted"
        if any(_route(record) == "midstream_fallback" for record in records):
            route = "midstream_fallback"
        times = [stamp for record in records for stamp in _times(record) if stamp is not None]
        first, last = (min(times), max(times)) if times else (None, None)
        duration = (last - first).total_seconds() if first and last else None
        metadata = preferred.metadata if preferred else {}
        rotation = (metadata.get("logger_rotation") or {}).get("fdm" if category == "ha" else category, {})
        remote = list(metadata.get("remote_log_servers") or [])
        reasons = []
        if complete:
            reasons.append(COMPLETE + (f"，实际时间跨度约{duration / 3600:.2f}小时" if duration is not None else "，日志时间无法判定"))
            if rotation.get("size_kib"):
                reasons.append(f"该日志使用约{rotation['size_kib'] / 1024:g}MiB轮转设置，份数{rotation.get('rotate_count') or '未取得'}；只读取当前文件，未取得轮转归档")
        elif stopped and not records:
            reasons.append("用户停止，此主机该类别未尝试")
        elif any(_stop_cause(record) for record in records):
            reasons.extend(_reason(record) for record in records)
        elif category in {"vobd", "syslog", "vmkwarning"}:
            if check and not check.get("success") and check.get("status") != "no_credentials":
                reasons.append(check.get("label") or "直连预检未成功")
            elif check.get("status") == "no_credentials" or not records:
                reasons.append("需要ESXi账号直连读取")
            else:
                reasons.extend(_reason(record) for record in records)
        elif records:
            reasons.extend(_reason(record) for record in records if not _read_complete(record))
        else:
            reasons.append("本次没有此主机该类别的采集记录，未核实是否可读取")
        unknown = sum(int(record.metadata.get("time_unknown_line_count") or 0) for record in records)
        if unknown:
            reasons.append(f"{unknown}行时间无法判定，已统计并保留有限原文样本")
        if remote:
            reasons.append("本主机配置将日志同时转发到 " + "、".join(remote) + "；更早的日志可到该服务器查询是否仍有留存")
        read_count = [record.metadata.get("scanned_line_count") for record in records
                      if isinstance(record.metadata.get("scanned_line_count"), int)]
        totals = [record.metadata.get("total_line_count") for record in records
                  if isinstance(record.metadata.get("total_line_count"), int)]
        retained = sum(len(record.value.get("lines") or []) for record in records if isinstance(record.value, dict))
        result.append({
            "data_type": ("fdm" if category == "ha" else category) + " 日志", "object": name,
            "entity_id": identifier, "category": "fdm" if category == "ha" else category,
            "source_route": route, "source": LABELS.get(route, "未确认来源"),
            "fallback_reason": chinese_text(str(metadata.get("fallback_reason") or (check.get("label") if not check.get("success") else "") or "")),
            "status": COMPLETE if complete else "资料不足", "read_status": "complete" if complete else "incomplete",
            "actual_start": display_time(first.isoformat() if first else None),
            "actual_end": display_time(last.isoformat() if last else None),
            "duration_seconds": duration, "read_complete": complete,
            "total_line_count": max(totals) if totals else None,
            "read_line_count": sum(read_count) if read_count else None, "retained_line_count": retained,
            "source_bytes_read": sum(int(record.metadata.get("source_bytes_read") or 0) for record in records),
            "unknown_time_line_count": unknown, "rotation": rotation, "remote_log_servers": remote,
            "reason": chinese_text("；".join(dict.fromkeys(reasons))), "continuous_coverage": False,
            "source_results": [{"source": record.source.api, "status": record.metadata.get("log_status"),
                                "read_complete": _read_complete(record), "input_pointer": record.raw_pointer}
                               for record in records],
        })
    for cause, keys in interrupted.items():
        host_ids = sorted({identifier for identifier, _ in keys if identifier in entities})
        target = [f"{len(host_ids)} 台主机"] if host_ids else []
        if any(category == "vpxd" for _, category in keys):
            target.append("vCenter")
        result.append({
            "data_type": "本次未读日志", "object": "、".join(target) or "本次环境", "status": "资料不足",
            "read_complete": False, "actual_start": "时间无法判定", "actual_end": "时间无法判定", "duration_seconds": None,
            "reason": stopped_text(cause, item=f"{len(keys)} 个日志项目"),
            "affected_log_count": len(keys), "affected_host_ids": host_ids,
        })
    result.append({"data_type": "vSAN 专用日志", "object": "本次环境", "category": "vsan",
                   "entity_id": "", "source": "接口不提供", "source_route": "not_attempted",
                   "status": "接口不提供", "read_status": "interface_not_provided", "read_complete": False,
                   "actual_start": "时间无法判定", "actual_end": "时间无法判定", "duration_seconds": None,
                   "reason": "当前支持的日志接口和HTTPS白名单不提供可读取的vSAN专用日志；vSAN性能、健康数据另行评估。"})
    return result


def log_period_summary(rows):
    hosts = defaultdict(list)
    for row in rows:
        for identifier in row.get("affected_host_ids", []):
            hosts.setdefault(identifier, [])
        if "category" in row and row["category"] not in {"vpxd", "vsan"}:
            hosts[row["entity_id"]].append(row)
    routes, reasons = Counter(), Counter()
    for group in hosts.values():
        route = "midstream_fallback" if any(row["source_route"] == "midstream_fallback" for row in group) else (
            "direct" if any(row["source_route"] == "direct" for row in group) else "vcenter" if any(row["source_route"] == "vcenter" for row in group) else "not_attempted"
        )
        routes[route] += 1
        if route in {"vcenter", "midstream_fallback"}:
            reason = next((row.get("fallback_reason") for row in group if row.get("fallback_reason")), "旧记录未保存选源原因")
            reasons[reason] += 1
    known = [row for group in hosts.values() for row in group if row.get("duration_seconds") is not None]
    def parse_display(text):
        try:
            return datetime.strptime(text.split("（")[0], "%Y年%m月%d日 %H:%M:%S")
        except ValueError:
            return None
    starts = [stamp for row in known if (stamp := parse_display(row["actual_start"]))]
    ends = [stamp for row in known if (stamp := parse_display(row["actual_end"]))]
    shortest = min(known, key=lambda row: row["duration_seconds"]) if known else None
    return {
        "actual_start": min(starts).strftime("%Y年%m月%d日 %H:%M:%S（北京时间）") if starts else "时间无法判定",
        "actual_end": max(ends).strftime("%Y年%m月%d日 %H:%M:%S（北京时间）") if ends else "时间无法判定",
        "shortest": {key: shortest[key] for key in ("object", "category", "duration_seconds")} if shortest else None,
        "direct_host_count": routes["direct"], "vcenter_host_count": routes["vcenter"] + routes["midstream_fallback"],
        "midstream_fallback_host_count": routes["midstream_fallback"], "not_attempted_host_count": routes["not_attempted"],
        "fallback_reason_counts": dict(reasons),
        "text": f"按最终日志路径归类：直连{routes['direct']}台，经vCenter{routes['vcenter'] + routes['midstream_fallback']}台"
                f"（含中途回退{routes['midstream_fallback']}台）；总体时间是已取得范围的外沿，不代表每类日志连续完整覆盖。",
    }
