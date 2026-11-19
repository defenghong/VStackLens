from __future__ import annotations

import hashlib
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from vstacklens.deep.contracts import (
    DatasetRecord, DeepDataset, DeepFinding, DeepResultStatus, DeepRuleResult, DeepSource,
    DeepWindow, FindingScope, ScopeType, evidence_ref, finding_id, now_utc_iso,
)
from vstacklens.deep.logs import _network_signal_details, parse_log_line_timestamp
from vstacklens.deep.collection_window import instant


_LATENCY_ASSET = re.compile(
    r"(?:NFS(?:\d+)?\s+volume\s+(?P<nfs>.+?)|ScsiDeviceIO:.*?\bDevice\s+(?P<device>\S+))"
    r"\s+performance has deteriorated", re.IGNORECASE,
)
_LATENCY_VALUE = re.compile(
    r"\bto\s+(?P<value>\d+(?:\.\d+)?)\s*(?:\((?P<unit>us|ms)\)|(?P<word>microseconds|milliseconds))",
    re.IGNORECASE,
)
_DRIVER = re.compile(
    r"\b(?:WARNING|ERROR)\b[: ]+(?P<driver>[a-zA-Z][\w-]*):\s*(?P<function>[\w]+):\d+:"
    r".{0,80}?\[(?P<nic>vmnic\d+)\s*:", re.IGNORECASE,
)


def local_time(value: datetime | None) -> str:
    return value.astimezone(ZoneInfo("Asia/Shanghai")).strftime("%Y年%m月%d日 %H:%M:%S") if value else "时间无法判定"


def source_line_number(record: DatasetRecord, line_index: int) -> int | None:
    numbers = record.metadata.get("source_line_numbers") or []
    if line_index < len(numbers) and numbers[line_index] is not None:
        return int(numbers[line_index])
    for group in record.metadata.get("source_line_ranges") or []:
        try:
            if int(group["record_line_start"]) <= line_index + 1 <= int(group["record_line_end"]):
                return int(group["source_line_start"]) + line_index + 1 - int(group["record_line_start"])
        except (KeyError, ValueError, TypeError):
            continue
    return None


def _rows(dataset: DeepDataset):
    seen = set()
    for record in dataset.records:
        if record.kind != "log" or not isinstance(record.value, dict):
            continue
        packed_rows = record.metadata.get("analysis_rows")
        if isinstance(packed_rows, list):
            for packed in packed_rows:
                stamp = packed.get("timestamp_utc")
                timestamp = instant(stamp)
                identity = (record.entity.stable_id, timestamp, packed.get("content_hash"))
                if timestamp and identity in seen:
                    continue
                if timestamp:
                    seen.add(identity)
                yield record, {
                    **packed, "line": packed.get("line", ""), "timestamp": timestamp,
                    "input_pointer": record.raw_pointer, "timestamp_display": local_time(timestamp),
                }
            continue
        for index, line in enumerate(record.value.get("lines") or []):
            number = source_line_number(record, index)
            timestamp = parse_log_line_timestamp(str(line))
            identity = (record.entity.stable_id, timestamp, hashlib.sha256(str(line).rstrip("\r\n").encode()).hexdigest()) if timestamp else (
                record.entity.stable_id, record.selector.get("category"), number, line,
            )
            if identity in seen:
                continue
            seen.add(identity)
            timestamp = parse_log_line_timestamp(str(line))
            yield record, {
                "line": str(line), "timestamp": timestamp,
                "source_line_number": number, "input_pointer": record.raw_pointer,
                "timestamp_display": local_time(timestamp),
            }


def _evidence(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    available = [row for row in rows if row.get("line")]
    selected = available if len(available) <= 10 else [*available[:5], *available[-5:]]
    return [{
        **{key: row[key] for key in ("line", "source_line_number", "input_pointer", "timestamp_display")},
        "timestamp_utc": row["timestamp"].isoformat().replace("+00:00", "Z") if row["timestamp"] else None,
    } for row in selected]


def _coverage(record: DatasetRecord) -> tuple[datetime | None, datetime | None]:
    values = []
    for value in (record.window.start, record.window.end):
        try:
            values.append(datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC))
        except ValueError:
            continue
    return (min(values), max(values)) if values else (None, None)


def _combined_source(rows: list[dict[str, Any]]) -> DatasetRecord:
    first = rows[0]["_source"]
    ranges = [_coverage(row["_source"]) for row in rows]
    starts = [start for start, _end in ranges if start]
    ends = [end for _start, end in ranges if end]
    if not starts or not ends:
        return first
    window = first.window.model_copy(update={
        "start": min(starts).isoformat().replace("+00:00", "Z"),
        "end": max(ends).isoformat().replace("+00:00", "Z"),
    })
    return first.model_copy(update={"window": window})


def enrich_nic_devices(host: Any, devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    try:
        network = getattr(getattr(host, "config", None), "network", None)
        names = {
            str(getattr(pnic, "pci", "") or "").casefold(): str(getattr(pnic, "device", "") or "")
            for pnic in getattr(network, "pnic", []) or []
        }
    except Exception:
        return devices
    return [
        {**device, "physical_nic": names.get(str(device.get("pci_address") or "").casefold(), "")}
        if device.get("category") == "nic" else device
        for device in devices
    ]


def _make_record(
    dataset: DeepDataset, source: DatasetRecord, rule_id: str, dimension: str,
    rows: list[dict[str, Any]], value: dict[str, Any], summary: str,
    *, kind: str = "log_signal", finding: bool = True,
) -> DatasetRecord:
    suffix = hashlib.sha256((source.entity.stable_id + dimension).encode()).hexdigest()[:16]
    record_id = f"decoded-{rule_id.lower()}-{suffix}"
    times = [row["timestamp"] for row in rows if row["timestamp"] is not None]
    begin, end = _coverage(source)
    if times:
        begin = begin or min(times)
        end = end or max(times)
    return DatasetRecord(
        record_id=record_id, dataset_id=dataset.dataset_id, kind=kind, entity=source.entity,
        collected_at_utc=source.collected_at_utc,
        source=DeepSource(api="ESXi log decoding", collector="vstacklens.deep.log_signals"),
        selector={"rule_id": rule_id, "dimension": dimension},
        window=DeepWindow(
            start=begin.isoformat().replace("+00:00", "Z") if begin else source.window.start,
            end=end.isoformat().replace("+00:00", "Z") if end else source.window.end,
            sample_count=len(rows), expected_sample_count=len(rows),
            completeness=1.0 if times else 0.0,
        ),
        value=value, unit="count", finding=finding and bool(times), summary=summary,
        raw_pointer=f"derived/{kind}.ndjson#{record_id}",
        metadata={
            "rule_id": rule_id, "analysis_normalized": True,
            "coverage_complete": source.metadata.get("pagination_complete") is True,
            "raw_log_evidence": _evidence(rows),
            "input_pointers": sorted({row["input_pointer"] for row in rows}),
            "time_unknown_line_count": sum(row["timestamp"] is None for row in rows),
            "occurrence_first_utc": min(times).isoformat() if times else None,
            "occurrence_last_utc": max(times).isoformat() if times else None,
        },
    )


def _version_details(dataset: DeepDataset, source: DatasetRecord, driver: str, nic: str) -> dict[str, Any]:
    candidates = []
    for record in dataset.records:
        if record.kind != "hardware" or record.entity.stable_id != source.entity.stable_id:
            continue
        if not isinstance(record.value, dict):
            continue
        candidates.extend(
            device for device in record.value.get("devices", [])
            if device.get("category") == "nic"
            and str(device.get("driver_name") or "").casefold() == driver.casefold()
        )
    exact = [item for item in candidates if item.get("physical_nic") == nic]
    if exact:
        candidates = exact
    versions = {
        (str(item.get("driver_version") or ""), str(item.get("firmware_version") or ""))
        for item in candidates
    }
    if len(versions) != 1:
        return {"driver_version": "", "firmware_version": "", "version_association": "unavailable"}
    driver_version, firmware_version = next(iter(versions))
    return {
        "driver_version": driver_version, "firmware_version": firmware_version,
        "version_association": "exact_physical_nic" if exact else "same_host_driver_versions_consistent",
        "version_candidate_count": len(candidates),
    }


def _merge_driver_context(drivers: dict) -> None:
    for key in list(drivers):
        host, nic, driver, error_type = key
        if error_type != "hwrm_snd_fw_msg":
            continue
        target = (host, nic, driver, "filter_programming_error")
        known = sorted(
            row["timestamp"].timestamp() for row in drivers.get(target, []) if row["timestamp"]
        )
        if not known:
            continue
        unmatched = []
        for row in drivers[key]:
            if row["timestamp"] is None:
                unmatched.append(row)
                continue
            timestamp = row["timestamp"].timestamp()
            position = bisect_left(known, timestamp)
            neighbours = known[max(0, position - 1):position + 1]
            if any(abs(timestamp - candidate) <= 1 for candidate in neighbours):
                drivers[target].append(row)
            else:
                unmatched.append(row)
        if unmatched:
            drivers[key] = unmatched
        else:
            del drivers[key]


def parse_signal_line(line: str) -> dict:
    parsed = {}
    asset, latency = _LATENCY_ASSET.search(line), _LATENCY_VALUE.search(line)
    if asset and latency:
        unit = latency.group("unit") or latency.group("word")
        parsed.update(asset=(asset.group("nfs") or asset.group("device")).strip(),
                      latency_ms=float(latency.group("value")) * (1 if unit.casefold() in {"ms", "milliseconds"} else 0.001))
    driver = _DRIVER.search(line)
    if driver:
        error = "filter_programming_error" if re.search(r"HWRM_CFA_L2_FILTER_ALLOC|failed to apply the filter", line, re.I) else driver.group("function").casefold()
        parsed.update(driver=driver.group("driver"), nic=driver.group("nic").casefold(), driver_error_type=error)
        sequence = re.search(r"HWRM cmd error.*\bseq\s+(\d+)", line, re.I)
        if sequence:
            parsed["sequence"] = sequence.group(1)
    if re.search(r"\blink(?:\s+is)?\s+(?:up|down)\b|\blinkstate\b|\blink state\b", line, re.I):
        interfaces, states = _network_signal_details(line)
        if interfaces and len(states) == 1:
            parsed.update(interfaces=sorted(interfaces), link_state=next(iter(states)))
    if re.search(r"\bAPD\b|\bPDL\b|all paths down|permanent device loss|Lost connection to the server|Restored connection", line, re.I):
        parsed["connection"] = "recovery" if re.search(r"restor|recover|exit|cleared|end.*APD", line, re.I) else "failure"
    return parsed


_DRIVER_WORLD = re.compile(r"\bcpu\d+:(\d+)\)")
_DRIVER_ADAPTER = re.compile(r"\[vmnic\d+\s*:\s*([^\]]+)\]", re.I)
_PRIMARY_COMMAND = re.compile(r"\bcmd_type\s+0x([0-9a-f]+)", re.I)
_CONTEXT_COMMAND = re.compile(r"\bcmd:([0-9a-f]+)", re.I)


def _same_driver_context(primary, companion):
    for pattern in (_DRIVER_WORLD, _DRIVER_ADAPTER):
        parent, child = pattern.search(primary["line"]), pattern.search(companion["line"])
        if parent and child and parent[1].casefold() != child[1].casefold():
            return False
    command, wrapped = _PRIMARY_COMMAND.search(primary["line"]), _CONTEXT_COMMAND.search(companion["line"])
    return not (command and wrapped and int(command[1], 16) != int(wrapped[1], 16))


def _claimed_driver_context(drivers, claimed):
    """Associate only the paired firmware wrapper/filter messages of one command."""
    if not claimed:
        return set()
    scopes = defaultdict(list)
    for (host, nic, driver, _kind), rows in drivers.items():
        if driver.casefold() == "bnxtnet":
            scopes[(host, nic, driver)].extend(rows)
    companions = set()
    for rows in scopes.values():
        files = defaultdict(list)
        for row in rows:
            files[row["_source"].record_id].append(row)
        for source_rows in files.values():
            source_rows.sort(key=lambda row: (
                row["timestamp"], int(row["source_line_number"]) if str(row.get("source_line_number")).isdigit() else 0,
            ))
            primary = None
            assigned = defaultdict(list)
            for wrapper, filter_row in zip(source_rows, source_rows[1:]):
                data, following = wrapper["parsed_signal"], filter_row["parsed_signal"]
                if data.get("sequence"):
                    primary = wrapper
                    continue
                if data["driver_error_type"] != "hwrm_snd_fw_msg" or following["driver_error_type"] != "filter_programming_error":
                    continue
                if following.get("sequence") or filter_row["timestamp"] - wrapper["timestamp"] > timedelta(milliseconds=2):
                    continue
                if not primary or primary["identity"] not in claimed or primary["parsed_signal"]["driver_error_type"] != "filter_programming_error":
                    continue
                if filter_row["timestamp"] - primary["timestamp"] > timedelta(milliseconds=20):
                    continue
                pair = (wrapper, filter_row)
                if all(_same_driver_context(primary, row) for row in pair):
                    assigned[primary["identity"]].append(pair)
            for pairs_for_command in assigned.values():
                if len(pairs_for_command) == 1:
                    companions.update(row["identity"] for row in pairs_for_command[0])
    return companions


def decode_log_signals(dataset: DeepDataset, *, claimed=(), claims_by_rule=None, event_samples=()) -> tuple[list[DatasetRecord], list[dict[str, Any]]]:
    from vstacklens.deep.kb_evidence import log_identity
    from vstacklens.deep.driver_findings import driver_ports
    from vstacklens.deep.presence import RECENT_INTERVAL
    from vstacklens.deep.occurrence_counts import window_counts

    claims = claims_by_rule or {}
    latency_owned = claims.get("STO-LOG-001", ())
    driver_owned = claims.get("NET-LOG-001", ())
    overlap_remaining = defaultdict(Counter)
    storage = defaultdict(list)
    drivers = defaultdict(list)
    links = defaultdict(list)
    driver_links = defaultdict(list)
    connections = defaultdict(list)
    from vstacklens.deep.collection_window import HistoricalExclusions, collection_window, grading_exclusion, grading_window
    capture_start, capture_end = collection_window(dataset)
    window = grading_window(dataset)
    recent_start = window[1] - RECENT_INTERVAL if window else None
    outside = HistoricalExclusions()
    latency_excluded = defaultdict(lambda: {"below_absolute_minimum": 0, "inside_collection_window": 0})
    for source, row in _rows(dataset):
        identity = log_identity(source, row)
        if identity in claimed:
            continue
        row["_source"] = source
        row["identity"] = identity
        host = source.entity.stable_id
        parsed = row.get("parsed_signal") or parse_signal_line(row["line"])
        row["parsed_signal"] = parsed
        reason = grading_exclusion(row["timestamp"], window)
        if "driver" in parsed and reason in {None, "older_record"}:
            drivers[(host, parsed["nic"], parsed["driver"], parsed["driver_error_type"])].append(row)
        if reason:
            if parsed:
                outside.add(source.selector.get("category", "log"), reason, row["timestamp"], source.raw_pointer, parsed.get("asset"))
            continue
        if "latency_ms" in parsed and identity not in latency_owned:
            row["latency_ms"] = parsed["latency_ms"]
            key = (host, parsed["asset"])
            overlap_remaining["STO-LOG-001"][(source.entity.display_ref, source.selector.get("category"), parsed["asset"])] += 1
            if row["latency_ms"] < 10:
                latency_excluded[key]["below_absolute_minimum"] += 1
            elif capture_start and capture_end and row["timestamp"] and capture_start <= row["timestamp"] <= capture_end:
                latency_excluded[key]["inside_collection_window"] += 1
            else:
                storage[key].append(row)
        if parsed.get("link_state") == "down" and len(parsed["interfaces"]) == 1:
            driver_links[host, parsed["interfaces"][0]].append(row)
        if "link_state" in parsed and identity not in claims.get("NET-DEEP-001", ()):
            for nic in parsed["interfaces"]:
                links[(host, nic)].append({**row, "state": parsed["link_state"]})
        if "connection" in parsed and identity not in claims.get("STO-DEEP-001", ()):
            connections[host].append(row)

    records = []
    observations = []
    for (host, asset), rows in storage.items():
        times = [row["timestamp"] for row in rows if row["timestamp"]]
        peak = max(row["latency_ms"] for row in rows)
        value = {
            "storage_or_device": asset, "count": len(rows), "peak_latency_ms": round(peak, 6),
            "absolute_minimum_ms": 10, "excluded_counts": latency_excluded[(host, asset)],
            "daily_counts": dict(Counter(
                stamp.astimezone(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d") for stamp in times
            )),
            "first_seen_utc": min(times).isoformat().replace("+00:00", "Z") if times else None,
            "last_seen_utc": max(times).isoformat().replace("+00:00", "Z") if times else None,
            "first_seen_display": local_time(min(times) if times else None),
            "last_seen_display": local_time(max(times) if times else None),
            "priority": "P2" if len(rows) >= 10 or peak >= 50 else "P3",
        }
        summary = (
            f"已取得日志中，存储或设备 {asset} 出现 {len(rows)} 次延迟恶化提示，"
            f"最高记录延迟为 {peak:.3f} 毫秒。"
        )
        source = _combined_source(rows)
        record = _make_record(dataset, source, "STO-LOG-001", asset, rows, value, summary)
        records.append(record)
        for row in rows:
            if row["timestamp"]:
                observations.append({
                    "timestamp": row["timestamp"], "entity": source.entity,
                    "rule_ids": ["STO-LOG-001"], "evidence_kind": "log",
                    "sample": {
                        "timestamp": row["timestamp"].isoformat(), "message": row["line"],
                        "asset_key": asset, "input_pointers": [row["input_pointer"]],
                    },
                })
    companions = _claimed_driver_context(drivers, driver_owned)
    for key, rows in list(drivers.items()):
        remaining = [row for row in rows if row["identity"] not in driver_owned and row["identity"] not in companions]
        for row in remaining:
            source = row["_source"]
            overlap_remaining["NET-LOG-001"][(source.entity.display_ref, source.selector.get("category"), key[1])] += 1
        if remaining:
            drivers[key] = remaining
        else:
            del drivers[key]
    _merge_driver_context(drivers)
    if drivers and event_samples:
        _driver_event_links(dataset, event_samples, driver_links)
    for (host, nic), rows, cycles in driver_ports(drivers):
        driver_names = sorted({row["parsed_signal"]["driver"] for row in rows})
        errors = sorted({row["parsed_signal"]["driver_error_type"] for row in rows})
        driver = "、".join(driver_names)
        source = _combined_source(rows)
        begin, end = _coverage(source)
        duration = max(0, (end - begin).total_seconds()) if begin and end else 0
        recent = [stamp for stamp in cycles if recent_start and recent_start <= stamp <= window[1]]
        down = []
        for item in driver_links.get((host, nic), ()):
            stamp = item["timestamp"]
            if not (recent_start and recent_start <= stamp <= window[1]):
                continue
            index = bisect_left(recent, stamp)
            if any(abs((stamp - other).total_seconds()) <= 60 for other in recent[max(0, index - 1):index + 1]):
                down.append({"timestamp_utc": stamp.isoformat(), "input_pointer": item["input_pointer"],
                             "source_line_number": item.get("source_line_number")})
        priority = "P2" if down else "P3" if len(recent) >= 3 else None
        value = {
            "nic": nic, "driver": driver, "error_type": "、".join(errors),
            "line_count": len(rows), "occurrence_count": len(cycles),
            "recent_occurrence_count": len(recent), "link_down_evidence": down,
            "count_window": window_counts(cycles, window[1] if window else None),
            "coverage_duration_seconds": duration,
            "occurrences_per_minute": round(len(cycles) / (duration / 60), 4) if duration else None,
            "first_seen_display": local_time(cycles[0]),
            "last_seen_display": local_time(cycles[-1]),
            "link_down_count": len(down), "priority": priority,
            "link_correlation_tolerance_seconds": 60,
            **(_version_details(dataset, source, driver, nic) if len(driver_names) == 1 else {}),
        }
        rate = f"{value['occurrences_per_minute']:.2f} 轮/分钟" if duration else "频率资料不足"
        summary = (
            f"{nic} 的 {driver} 驱动在已取得日志中出现 {len(cycles)} 轮报错"
            f"（{len(rows)} 行），样本覆盖跨度 {duration / 60:.2f} 分钟，约 {rate}。"
        )
        record = _make_record(dataset, source, "NET-LOG-001", nic, rows, value, summary)
        record.metadata["input_pointers"] = sorted({*record.metadata["input_pointers"], *(item["input_pointer"] for item in down)})
        records.append(record)
        for row in rows:
            if row["timestamp"] in cycles:
                observations.append({
                    "timestamp": row["timestamp"], "entity": source.entity,
                    "rule_ids": ["NET-LOG-001"], "evidence_kind": "log",
                    "sample": {
                        "timestamp": row["timestamp"].isoformat(), "message": row["line"],
                        "asset_key": nic, "input_pointers": [row["input_pointer"]],
                    },
                })
    for (host, nic), rows in links.items():
        samples = [{
            "timestamp": row["timestamp"].isoformat().replace("+00:00", "Z"),
            "message": row["line"], "event_type": "LogLinkState",
            "input_pointers": [row["input_pointer"]],
        } for row in rows if row["timestamp"]]
        record = _make_record(
            dataset, _combined_source(rows), "NET-DEEP-001", nic, rows,
            {"transition_count": len(samples)}, "日志中已取得物理网卡链路状态变化。", kind="event", finding=False,
        )
        record.metadata["event_samples"] = samples
        records.append(record)
    for rows in connections.values():
        recoveries = [row for row in rows if row.get("parsed_signal", {}).get("connection") == "recovery"]
        failures = [row for row in rows if row not in recoveries]
        # These broad legacy signals do not establish an APD timeout,
        # continued outage or a PDL device backing a datastore.
        record = _make_record(
            dataset, _combined_source(rows), "STO-DEEP-001", "storage_connection", rows,
            {"failure_count": len(failures), "recovery_count": len(recoveries)},
            "保留存储连接提示，缺少定级所需的路径超时、恢复或设备承载证据。",
            finding=False,
        )
        record.window.completeness = 0.0
        record.metadata.update(coverage_complete=False, grading_context="storage_connection_context_unverified")
        records.append(record)
    if latency_excluded:
        dataset.collection_log.append({
            "action": "analysis.log_latency_exclusions", "status": "ok",
            "groups": [{"host_id": host, "asset": asset, **counts}
                       for (host, asset), counts in latency_excluded.items() if any(counts.values())],
        })
    if outside.groups:
        dataset.collection_log.append(outside.diagnostic("analysis.log_history_window", window))
    if claims:
        dataset.collection_log.append({
            "action": "analysis.legacy_log_overlap", "status": "ok",
            "rules": {identifier: {
                "matched_rows": len(claims.get(identifier, ())),
                "companion_rows": len(companions) if identifier == "NET-LOG-001" else 0,
                "remaining_rows": [
                    {"host": host, "category": category, "object": name, "count": count}
                    for (host, category, name), count in overlap_remaining[identifier].items()
                ],
            } for identifier in ("NET-LOG-001", "STO-LOG-001")},
        })
    return records, observations


def _driver_event_links(dataset, samples, links):
    from vstacklens.deep.kb_evidence import event_observation
    from vstacklens.deep.kb_inventory import InventoryFacts
    from vstacklens.deep.kb_rules import event_alias
    from vstacklens.deep.kb_uplinks import link_transitions

    inventory = InventoryFacts(dataset)
    for sample in samples:
        if event_alias(sample.get("event_type_id") or sample.get("event_type")) != "net.vmnic.linkstate.down":
            continue
        row = event_observation(sample, inventory)
        if row.host and row.stamp and row.pointer:
            for nic, down in link_transitions(row):
                if down:
                    links[row.host.stable_id, nic].append({"timestamp": row.stamp, "input_pointer": row.pointer})


def analyze_log_rule(dataset: DeepDataset, rule: Any) -> tuple[DeepRuleResult, list[DeepFinding]]:
    records = [
        record for record in dataset.records
        if record.kind == "log_signal" and record.metadata.get("rule_id") == rule.rule_id
    ]
    findings = []
    refs = []
    driver_rule = rule.rule_id == "NET-LOG-001"
    refreshed = {(record.entity.stable_id, record.value.get("nic")) for record in records
                 if isinstance(record.value, dict) and "recent_occurrence_count" in record.value}
    for record in records:
        if record.window.completeness < 1 or not record.finding or not isinstance(record.value, dict):
            continue
        value = record.value
        if driver_rule and "recent_occurrence_count" not in value and (record.entity.stable_id, value.get("nic")) in refreshed:
            continue
        ref = evidence_ref(record, derivation=record.metadata.get("input_pointers"))
        ref.value_summary["raw_log_evidence"] = record.metadata.get("raw_log_evidence", [])
        refs.append(ref.ref)
        dimension = str(record.selector.get("dimension") or rule.dimension_key)
        scope = FindingScope(
            scope_type=ScopeType.ENTITY, scope_id=record.entity.stable_id,
            dimension_key=f"{rule.dimension_key}:{dimension}",
        )
        priority = value.get("priority") if not driver_rule or "recent_occurrence_count" in value else None
        findings.append(DeepFinding(
            finding_id=finding_id(rule.rule_id, scope), rule_id=rule.rule_id,
            rule_version=rule.rule_version, title=rule.title, category=rule.category,
            confidence_class=rule.confidence_class, scope=scope,
            display_priority=priority, impact="medium" if priority == "P2" else "low",
            urgency="planned", fact=record.summary, finding=record.summary,
            entities=[record.entity], evidence=[ref],
            verification_guidance=rule.verification_guidance,
            diagnosis_boundary=rule.diagnosis_boundary + (
                " 驱动和固件版本来自同主机同驱动设备的一致版本，未建立该端口与单一设备的一一对应。"
                if record.value.get("version_association") == "same_host_driver_versions_consistent"
                else ""
            ),
        ))
    return DeepRuleResult(
        rule_id=rule.rule_id, rule_version=rule.rule_version, category=rule.category,
        profile=rule.profile,
        status=DeepResultStatus.FINDING if findings else DeepResultStatus.INSUFFICIENT_DATA,
        reason="" if findings else "没有取得可核实的日志信号或必要时间资料。",
        finding_ids=[item.finding_id for item in findings], evidence_refs=refs,
        evaluated_at_utc=now_utc_iso(),
    ), findings
