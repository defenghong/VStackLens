"""Grade vSAN congestion from one cluster's actual samples and health evidence."""
from __future__ import annotations

from datetime import timedelta

from vstacklens.deep.collection_window import instant
from vstacklens.deep.config_grades import _record, numeric
from vstacklens.deep.contracts import evidence_ref
from vstacklens.deep.host_preflight import field


def response_samples(output):
    values, points = [], {}
    timed = 0
    for entity in output:
        info = field(entity, "sampleInfo")
        stamps = info.split(",") if isinstance(info, str) else []
        for series in field(entity, "value") or ():
            raw = field(series, "values")
            if raw is None:
                raw = field(series, "value") or ()
            raw = raw.split(",") if isinstance(raw, str) else raw
            for index, sample in enumerate(raw):
                try:
                    value = float(sample)
                except (TypeError, ValueError):
                    continue
                if numeric(value) is None or value < 0:
                    continue
                values.append(value)
                if len(stamps) == len(raw) and (stamp := instant(stamps[index].strip())) is not None:
                    points[stamp] = max(value, points.get(stamp, value))
                    timed += 1
    if points and timed == len(values):
        ordered = sorted(points)
        return [points[stamp] for stamp in ordered], [stamp.isoformat() for stamp in ordered]
    return values, []


def _cluster_verified(record, dataset):
    if record.entity.type != "ClusterComputeResource" or record.metadata.get("cluster_identity_verified") is False:
        return False
    return (record.source.collector != "pyvmomi.deep.vsan.performance"
            or record.metadata.get("cluster_identity_verified") is True or dataset.manifest.scope.get("clusters") == 1)


def performance_points(record):
    values = record.metadata.get("sample_values")
    if not isinstance(values, list):
        value = record.value.get("max") if isinstance(record.value, dict) else record.value
        values = [value]
    timestamps = record.metadata.get("sample_timestamps")
    if timestamps is not None:
        return [(stamp, value) for raw, sample in zip(timestamps, values, strict=True)
                if (stamp := instant(raw)) is not None and (value := numeric(sample)) is not None and value >= 0
                ] if isinstance(timestamps, list) and len(timestamps) == len(values) else []
    start, end = instant(record.window.start), instant(record.window.end)
    interval = record.interval_sec or record.window.interval_sec
    if start and end and (len(values) == 1 and start == end or
                         len(values) > 1 and interval and end - start == timedelta(seconds=interval * (len(values) - 1))):
        return [(start + timedelta(seconds=(interval or 0) * index), value)
                for index, sample in enumerate(values) if (value := numeric(sample)) is not None and value >= 0]
    return []


def _latency_points(record):
    scale = {"millisecond": 1, "ms": 1, "time_ms": 1, "microsecond": 0.001, "us": 0.001, "time_us": 0.001,
             "second": 1000, "time_s": 1000, "time_ns": 0.000001}.get(record.unit)
    return [(stamp, value * scale) for stamp, value in performance_points(record)] if scale else []


def normalize_congestion_inputs(dataset, thresholds):
    latency = {}
    health = {}
    for record in dataset.records:
        if record.kind == "vsan_perf" and record.metadata.get("rule_id") == "VSAN-DEEP-006":
            latency.setdefault(record.entity.stable_id, []).append(record)
        if record.kind == "vsan_health" and isinstance(record.value, dict) and record.value.get("status") == "ok":
            checks = [row for row in record.value.get("checks", ()) if str(row.get("name") or "").casefold() == "congestion"]
            grades = [{"red": "P2", "yellow": "P3"}.get(row.get("status")) for row in checks]
            grade = min((grade for grade in grades if grade), default=None)
            if grade:
                health.setdefault(record.entity.stable_id, []).append((record, grade))
    records, derived = [], []
    for source in dataset.records:
        if source.metadata.get("rule_id") != "VSAN-DEEP-005" or source.kind != "vsan_perf":
            records.append(source)
            continue
        threshold = thresholds.get("TH-VSAN-CONGESTION-HIGH").value
        points = performance_points(source)
        high = {stamp for stamp, value in points if value >= threshold}
        values = source.metadata.get("sample_values")
        peak = max((number for value in values or () if (number := numeric(value)) is not None), default=None)
        if peak is None:
            peak = numeric(source.value.get("max")) if isinstance(source.value, dict) else numeric(source.value)
        matched = []
        verified = _cluster_verified(source, dataset)
        if verified:
            for row in latency.get(source.entity.stable_id, ()):
                if _cluster_verified(row, dataset) and any(stamp in high and value >= 20 for stamp, value in _latency_points(row)):
                    matched.append(row)
        grade = "P2" if matched else "P3" if peak is not None and peak >= threshold else None
        same_health = [(row, level) for row, level in health.get(source.entity.stable_id, ())
                       if verified and instant(row.window.end) in high and row.window.start == row.window.end]
        if grade and same_health:
            grade = min(grade, *(level for _, level in same_health))
        summary = f"已取得的性能样本显示 vSAN 拥塞，最高为 {peak:g}。" if grade else "没有取得达到拥塞阈值的性能样本。"
        if matched:
            summary += "同一集群同一采样时刻的延迟也达到 20 毫秒。"
        elif grade:
            summary += "同一采样时刻的高延迟未能核实。"
        if not verified:
            grade, summary = None, "有 vSAN 性能记录，但无法核实唯一集群身份，保留资料不足。"
        value = {"max": peak, "latency_correlated": bool(matched), "health_correlated": bool(same_health)}
        row = _record(source, grade, value=value, summary=summary, complete=peak is not None and verified)
        row.metadata["input_pointers"].extend(ref.raw_pointer for ref in [*matched, *(item for item, _ in same_health)])
        row.metadata["congestion_health_records"] = [item.raw_pointer for item, _ in same_health]
        records.append(row)
        derived.append(row)
    return dataset.model_copy(update={"records": records}), derived


def merge_congestion_findings(dataset, findings, results):
    """Keep one congestion conclusion when health and samples identify the same observation."""
    lookup = {record.raw_pointer: record for record in dataset.records}
    replacements = {}
    merged_health = set()
    for finding in findings:
        if finding.rule_id != "VSAN-DEEP-005":
            continue
        pointers = {pointer for ref in finding.evidence for pointer in
                    (lookup.get(ref.raw_pointer).metadata.get("congestion_health_records", ()) if lookup.get(ref.raw_pointer) else ())}
        for pointer in pointers:
            if record := lookup.get(pointer):
                finding.evidence.append(evidence_ref(record))
            for other in findings:
                if other.rule_id == "knowledge.vsan-016" and any(ref.raw_pointer == pointer for ref in other.evidence):
                    finding.display_priority = min(finding.display_priority, other.display_priority)
                    replacements[other.finding_id] = finding.finding_id
                    merged_health.add(other.finding_id)
    for result in results:
        result.finding_ids = list(dict.fromkeys(replacements.get(key, key) for key in result.finding_ids))
    return [finding for finding in findings if finding.finding_id not in merged_health]
