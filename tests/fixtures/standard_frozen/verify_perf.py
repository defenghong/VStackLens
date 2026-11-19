"""Independent arithmetic over actual perf_probe NDJSON; never imports product code.

Two results are intentionally separate: legacy_equivalence reproduces the current
documented aggregation contract; source_semantics uses actual SDK counter units
and valid, timestamped samples. Matching a legacy defect is never an accuracy pass.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path


REFERENCES = {
    "percent_fixed_point": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/cpu_counters.html",
    "unit_enum": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.PerformanceManager.CounterInfo.Unit.html",
    "sample_alignment": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.PerformanceManager.IntSeries.html",
    "sample_interval": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.PerformanceManager.SampleInfo.html",
    "query_time_bounds": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.PerformanceManager.QuerySpec.html",
    "memory_kib": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/memory_counters.html",
    "network_delta": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/network_counters.html",
    "datastore_latency": "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/datastore_counters.html",
}


def _same(left, right):
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return abs(left - right) < 0.000001
    return left == right


def _observed_same(text, value):
    if value is None:
        return text == "None"
    if isinstance(value, (int, float)):
        try:
            return abs(Decimal(str(text)) - Decimal(str(value))) < Decimal("0.000001")
        except InvalidOperation:
            return False
    return text == str(value)


def _mean(items):
    return sum(items, Decimal(0)) / len(items)


def _round(value):
    return round(float(value), 2)


def _flatten(response, catalog):
    rows = []
    for entity in response:
        samples = entity["sample_info"]
        for series in entity["series"]:
            info = catalog.get(series["counter_id"], {})
            for index, raw in enumerate(series["values"]):
                sample = samples[index] if index < len(samples) else {}
                try:
                    number = Decimal(str(raw))
                    number = number if number.is_finite() else None
                except InvalidOperation:
                    number = None
                rows.append({"raw": number, "raw_projection": raw, "entity": entity["entity"], "interval": sample.get("interval"),
                             "timestamp": sample.get("timestamp"), "sample_index": index,
                             "sample_count": len(samples), "series_count": len(series["values"]),
                             "counter_id": series["counter_id"], "instance": series["instance"], **info})
    return rows


def _calculate(metric, rows, *, strict, detail=False):
    if not rows:
        return [] if detail else None
    canonical = metric["canonical_metric"]
    if detail:
        sums = defaultdict(Decimal)
        for row in rows:
            sums[row.get("name", "")] += row["raw"] if strict else max(Decimal(0), row["raw"])
        return [{"counter": name, "value": int(total) if total == int(total) else _round(total)}
                for name, total in sorted(sums.items()) if total > 0]
    if canonical == "pnic_error_count":
        total = sum((row["raw"] if strict else max(Decimal(0), row["raw"]) for row in rows), Decimal(0))
        return int(total) if total == int(total) else _round(total)
    if canonical == "swap_or_balloon_mb":
        groups = defaultdict(list)
        for row in rows:
            groups[row.get("name", "")].append(row["raw"] / 1024)
        return _round(sum((_mean(values) for values in groups.values()), Decimal(0)))
    if canonical == "cpu_ready_percent":
        values = []
        for row in rows:
            interval = row["interval"] if strict else row["interval"] or 300
            values.append(row["raw"] / Decimal(interval * 10) if interval > 0 else Decimal(0))
        return _round(_mean(values))
    values = []
    for row in rows:
        raw = row["raw"]
        percent = row.get("unit") == "percent" if strict else row.get("name") in {"cpu.usage.average", "mem.usage.average"}
        values.append(raw / 100 if percent and (strict or raw > 100) else raw)
    return _round(_mean(values))


def recompute_metric(metric, queries, catalog):
    """Independent raw recompute; return every defect or evidence gap explicitly."""
    attempts = [queries[query_id] for query_id in metric["query_ids"] if query_id in queries]
    rows = []
    used = None
    for attempt in attempts:
        candidate = _flatten(attempt.get("response", []), catalog)
        if candidate:
            rows, used = candidate, attempt
            break
    minimum = metric["minimum_samples"]
    detail = metric["method"] == "metric_detail"
    legacy = (_calculate(metric, rows, strict=False, detail=detail) if len(rows) >= minimum else ([] if detail else None)) if all(row["raw"] is not None for row in rows) else "legacy_would_raise"
    errors, limits = [], []
    if len(attempts) != len(metric["query_ids"]):
        limits.append("missing_query_evidence")
    if metric.get("error_type"):
        limits.append("production_metric_raised")
    for attempt in attempts:
        specs = attempt.get("specs", [])
        if len(specs) != 1:
            limits.append("unexpected_query_spec_count")
            continue
        spec = specs[0]
        if spec["entity"] != metric["entity"]:
            errors.append("query_entity_mismatch")
        try:
            seconds = (datetime.fromisoformat(spec["end_time"]) - datetime.fromisoformat(spec["start_time"])).total_seconds()
            if seconds != metric["window_minutes"] * 60:
                errors.append("actual_window_mismatch")
        except (ValueError, TypeError):
            limits.append("query_window_missing")
        if spec["interval_id"] != 300:
            errors.append("actual_interval_changed")
    if len(attempts) > 1:
        first, later = attempts[0]["specs"][0], attempts[1]["specs"][0]
        if (first["start_time"], first["end_time"]) != (later["start_time"], later["end_time"]):
            errors.append("fallback_window_mismatch")
        if any(metric_id["instance"] != "*" for metric_id in later["metric_ids"]):
            errors.append("fallback_not_wildcard")
    canonical = metric["canonical_metric"]
    expected_unit = ("percent" if canonical in {"cluster_cpu_usage_avg", "cpu_usage_avg", "memory_usage_avg"}
                     else "millisecond" if canonical in {"latency_avg_ms", "cpu_ready_percent"}
                     else "kiloBytes" if canonical == "swap_or_balloon_mb" else "number")
    expected_stats = ("delta" if canonical in {"cpu_ready_percent", "pnic_error_count"}
                      else "absolute" if canonical in {"memory_usage_avg", "latency_avg_ms", "swap_or_balloon_mb"} else "rate")
    expected_rollup = "summation" if expected_stats == "delta" else "average"
    valid = []
    per_series = defaultdict(set)
    invalid = []
    alignment = []
    for attempt in attempts:
        for entity in attempt.get("response", []):
            for series in entity["series"]:
                if len(series["values"]) != len(entity["sample_info"]):
                    alignment.append({"query_id": attempt["query_id"], "counter_id": series["counter_id"],
                                      "instance": series["instance"], "sample_info_count": len(entity["sample_info"]),
                                      "series_value_count": len(series["values"])})
    for row in rows:
        if row.get("unit") != expected_unit or row.get("stats_type") != expected_stats or row.get("rollup_type") != expected_rollup:
            limits.append("counter_metadata_missing_or_unexpected")
        reasons = []
        if row["entity"] != metric["entity"]:
            reasons.append("response_entity_mismatch")
        if row["raw"] is None:
            reasons.append("non_numeric_or_nonfinite")
        elif row["raw"] < 0:
            reasons.append("negative_nonnegative_quantity")
        if not isinstance(row["interval"], int) or isinstance(row["interval"], bool) or row["interval"] <= 0:
            reasons.append("invalid_sample_interval")
        if not row["timestamp"]:
            reasons.append("missing_sample_timestamp")
        if row["sample_index"] >= row["sample_count"]:
            reasons.append("series_sample_alignment")
        if used and row["timestamp"]:
            spec = used["specs"][0]
            try:
                timestamp = datetime.fromisoformat(row["timestamp"])
                if not (datetime.fromisoformat(spec["start_time"]) < timestamp <= datetime.fromisoformat(spec["end_time"])):
                    reasons.append("sample_outside_requested_window")
            except (ValueError, TypeError):
                reasons.append("sample_time_not_interpretable")
        if reasons:
            invalid.append({"counter_id": row["counter_id"], "instance": row["instance"],
                            "sample_index": row["sample_index"], "raw": row["raw_projection"], "reasons": reasons})
        else:
            valid.append(row)
            per_series[(row["counter_id"], row["instance"])].add(row["timestamp"])
    # Keep the existing flat-value minimum. The rule text does not independently
    # settle per-counter/per-instance temporal aggregation. Flag that ambiguity
    # only when a pooled minimum would accept fewer temporal samples per series.
    insufficient = len(valid) < minimum
    per_series_short = bool(valid) and any(len(times) < minimum for times in per_series.values())
    if not insufficient and per_series_short:
        limits.append("pooled_minimum_passes_but_per_series_minimum_unspecified")
    independent = _calculate(metric, valid, strict=True, detail=detail) if valid and not insufficient else ([] if detail else None)
    if insufficient and metric["production_value"] not in (None, []):
        errors.append("insufficient_valid_samples_exposed_as_value")
    if not _same(independent, metric["production_value"]):
        errors.append("source_unit_or_sample_recompute_mismatch")
    return {"metric_id": metric["metric_id"], "entity": metric["entity"], "canonical_metric": canonical,
            "method": metric["method"], "query_ids": metric["query_ids"],
            "production_value": metric["production_value"], "legacy_recomputed": legacy,
            "independent_recomputed": independent, "legacy_equivalence": "pass" if _same(legacy, metric["production_value"]) else "fail",
            "source_semantics": "fail" if errors else "unverified" if limits else "pass",
            "raw_values": len(rows), "valid_values": len(valid), "minimum_samples": minimum,
            "window_minutes": metric["window_minutes"], "valid_timestamps_by_series": [
                {"counter_id": key[0], "instance": key[1], "count": len(times)} for key, times in sorted(per_series.items())],
            "invalid_samples": invalid, "partial_series_alignment": alignment,
            "defects": sorted(set(errors)), "evidence_limits": sorted(set(limits)),
            "query_error_types": [attempt["error_type"] for attempt in attempts if attempt.get("error_type")]}


def verify_events(events):
    catalog = {}
    queries = {}
    metric_rows = []
    inventory = None
    rules = []
    limits = []
    for event in events:
        kind = event["event"]
        if kind == "counter_catalog":
            catalog[event["sampler_id"]] = {row["counter_id"]: row for row in event["counters"]}
        elif kind in {"query_start", "query_result"}:
            queries.setdefault(event["query_id"], {}).update(event)
        elif kind == "metric":
            metric_rows.append(event)
        elif kind == "inventory":
            inventory = event
        elif kind == "rule_input":
            rules.append(event)
        elif kind in {"evidence_limit", "probe_capture_error"}:
            limits.append(kind)
        elif kind == "probe_end" and event.get("restore_conflicts"):
            limits.append("probe_restore_conflict")
    if not any(event["event"] == "probe_end" for event in events):
        limits.append("probe_end_missing")
    checked = [recompute_metric(row, queries, catalog.get(row["sampler_id"], {})) for row in metric_rows]
    by_identity = defaultdict(list)
    for row in checked:
        key = (row["entity"]["object_type"], row["entity"]["moid"],
               "pnic_error_detail" if row["method"] == "metric_detail" else row["canonical_metric"])
        by_identity[key].append(row)
    bindings = []
    if inventory is None:
        limits.append("inventory_projection_missing")
    else:
        for obj in inventory["objects"]:
            for name, value in obj["metric_values"].items():
                found = by_identity.get((obj["object_type"], obj["object_key"], name), [])
                bindings.append({"object_type": obj["object_type"], "object_key": obj["object_key"], "metric": name,
                                 "inventory_value": value, "metric_ids": [row["metric_id"] for row in found],
                                 "status": "pass" if len(found) == 1 and _same(value, found[0]["production_value"]) else "fail"})
    rule_bindings = []
    for rule in rules:
        for name, value in rule["metric_values"].items():
            found = by_identity.get((rule["object_type"], rule["object_key"], name), [])
            sampling = rule.get("sampling") or {}
            failures = []
            if len(found) != 1 or not _same(value, found[0]["production_value"]):
                failures.append("metric_input_binding_mismatch")
            if value is None and rule["result_status"] == "passed":
                failures.append("missing_input_passed")
            if rule.get("observed_metric") == name and not _observed_same(rule.get("observed_value"), value):
                failures.append("observed_value_mismatch")
            if len(found) == 1:
                if sampling.get("window_minutes", found[0]["window_minutes"]) != found[0]["window_minutes"]:
                    failures.append("rule_window_mismatch")
                if sampling.get("minimum_samples", found[0]["minimum_samples"]) != found[0]["minimum_samples"]:
                    failures.append("rule_minimum_samples_mismatch")
            rule_bindings.append({"rule_id": rule["rule_id"], "object_type": rule["object_type"],
                                  "object_key": rule["object_key"], "metric": name, "rule_input": value,
                                  "result_status": rule["result_status"], "data_quality": rule["data_quality"],
                                  "observed_metric": rule.get("observed_metric"), "observed_value": rule.get("observed_value"),
                                  "rule_sampling": sampling, "defects": failures,
                                  "metric_ids": [row["metric_id"] for row in found],
                                  "status": "fail" if failures else "pass"})
    if not metric_rows:
        limits.append("no_metric_observations")
    if not rules:
        limits.append("rule_input_projection_missing")
    failed = sum(row["source_semantics"] == "fail" for row in checked)
    failed += sum(row["status"] == "fail" for row in bindings + rule_bindings)
    unverified = sum(row["source_semantics"] == "unverified" for row in checked)
    return {"status": "fail" if failed else "unverified" if limits or unverified else "pass",
            "origin": "new final-version QueryPerf response projections; prior run's missing original samples remain unavailable",
            "references": REFERENCES, "metric_count": len(checked), "query_count": len(queries),
            "metric_status_counts": dict(Counter(row["source_semantics"] for row in checked)),
            "inventory_binding_count": len(bindings), "rule_binding_count": len(rule_bindings),
            "failed_checks": failed, "evidence_limits": sorted(set(limits)),
            "metrics": checked, "inventory_bindings": bindings, "rule_bindings": rule_bindings,
            "limitations": ["No production arithmetic functions imported or called.",
                            "Existing flat-value minimum is retained; per-series temporal counts are recorded and unresolved ambiguity is unverified.",
                            "Live historical windows roll independently per metric; no cross-run equality is assumed."]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    events = [json.loads(line) for line in args.input.read_text("utf-8").splitlines() if line.strip()]
    result = verify_events(events)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
    print(json.dumps({key: value for key, value in result.items() if key not in {"metrics", "inventory_bindings", "rule_bindings"}}, ensure_ascii=False))
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
