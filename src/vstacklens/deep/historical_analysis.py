from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

from vstacklens.deep.collection_window import grading_exclusion, grading_window
from vstacklens.deep.contracts import DatasetRecord, DeepDataset, DeepEntity, DeepSource, DeepWindow
from vstacklens.deep.event_collection import event_analysis_incomplete, event_input_rows, event_time
from vstacklens.deep.event_rules import (
    EVENT_TYPES_BY_RULE, alarm_transition, event_message, matches_event, normal_drs_migration, vm_power_operation,
)
from vstacklens.deep.migration_presence import failure_reason


HISTORY_RULE_IDS = set(EVENT_TYPES_BY_RULE) - {"environment.statistics"}
ALARM_FLIP_COUNT = 20
_ALARM_RULES = {"CL-DEEP-007", "CL-DEEP-010"}


def primary_entities(sample: dict[str, Any]) -> list[DeepEntity]:
    values = []
    for item in sample.get("resolved_entities", []):
        if not isinstance(item, dict):
            continue
        try:
            values.append(DeepEntity.model_validate(item))
        except ValueError:
            continue
    if not values:
        return []
    ranks = {
        "VirtualMachine": 0, "Datastore": 1, "HostSystem": 2,
        "Network": 3, "DistributedVirtualSwitch": 3, "ClusterComputeResource": 4,
    }
    best = min(ranks.get(item.type.removeprefix("vim."), 5) for item in values)
    return [item for item in values if ranks.get(item.type.removeprefix("vim."), 5) == best]


def saved_event_samples(dataset: DeepDataset) -> list[dict[str, Any]]:
    samples = []
    if dataset.raw_events or dataset.event_analysis_inputs:
        for pointer, raw in event_input_rows(dataset.raw_events, dataset.event_analysis_inputs):
            sample = dict(raw)
            sample["resolved_entities"] = [{
                "type": item.get("type", "ManagedEntity"),
                "stable_id": item.get("id", ""),
                "display_ref": item.get("name", ""),
            } for item in raw.get("objects", []) if item.get("id")]
            sample["input_pointers"] = [pointer]
            samples.append(sample)
    else:
        for record in dataset.records:
            if record.kind not in {"event", "task"}:
                continue
            for raw in record.metadata.get("event_samples", []):
                if not isinstance(raw, dict):
                    continue
                sample = dict(raw)
                if not sample.get("resolved_entities"):
                    if record.entity.type.removeprefix("vim.") in {"Environment", "Aggregate"}:
                        continue
                    sample["resolved_entities"] = [record.entity.model_dump(mode="json")]
                sample["input_pointers"] = [record.raw_pointer] if record.raw_pointer else []
                samples.append(sample)
    unique: dict[tuple, dict[str, Any]] = {}
    for sample in samples:
        key = sample.get("event_key")
        identity = ("key", key) if key is not None else (
            sample.get("timestamp"), sample.get("event_type"), event_message(sample),
            tuple(item.stable_id for item in primary_entities(sample)),
        )
        if identity not in unique:
            unique[identity] = sample
        else:
            original = unique[identity]
            for entity in sample.get("resolved_entities", []):
                if entity not in original.get("resolved_entities", []):
                    original.setdefault("resolved_entities", []).append(entity)
            original["input_pointers"] = sorted(set(
                original.get("input_pointers", []) + sample.get("input_pointers", [])
            ))
    return list(unique.values())


def _alarm_name(sample: dict[str, Any]) -> str:
    transition = alarm_transition(sample)
    if transition:
        return transition[0]
    match = re.search(r"""Alarm\s+['\"](.+?)['\"]""", event_message(sample), re.IGNORECASE)
    return match.group(1) if match else ""


def _alarm_event_id(sample: dict[str, Any]) -> str:
    if sample.get("event_key") is not None:
        return f"key:{sample['event_key']}"
    identity = (event_time(sample), sample.get("event_type"), event_message(sample))
    return "event:" + hashlib.sha256(repr(identity).encode()).hexdigest()


def _record(
    dataset: DeepDataset, rule_id: str, entity: DeepEntity, samples: list[dict[str, Any]],
    *, finding: bool, value: Any, summary: str, complete: bool,
    identity_suffix: str = "",
) -> DatasetRecord:
    identity = entity.stable_id if not identity_suffix else repr((entity.stable_id, identity_suffix))
    suffix = hashlib.sha256(identity.encode()).hexdigest()[:16]
    record_id = f"normalized-{rule_id.lower()}-{suffix}"
    times = [event_time(sample) for sample in samples]
    times = [value for value in times if value is not None]
    start = min(times).isoformat().replace("+00:00", "Z") if times else dataset.manifest.created_at_utc
    end = max(times).isoformat().replace("+00:00", "Z") if times else dataset.manifest.created_at_utc
    kind = "task" if rule_id == "COMPUTE-DEEP-001" else "event"
    return DatasetRecord(
        record_id=record_id, dataset_id=dataset.dataset_id, kind=kind, entity=entity,
        collected_at_utc=dataset.manifest.created_at_utc,
        source=DeepSource(api="Saved event evidence", collector="vstacklens.deep.event_analysis"),
        selector={"rule_id": rule_id, **({("operation" if rule_id == "COMPUTE-DEEP-001" else "alarm"): identity_suffix} if identity_suffix else {})},
        window=DeepWindow(
            start=start, end=end, sample_count=len(samples), expected_sample_count=len(samples),
            completeness=1.0 if finding or complete else 0.0,
        ),
        value=value, unit="count", finding=finding, summary=summary,
        raw_pointer=f"derived/{kind}.ndjson#{record_id}",
        metadata={
            "rule_id": rule_id, "analysis_normalized": True,
            "coverage_complete": complete, "collection_degraded": not complete,
            "event_samples": samples[:20],
            "presence_host_ids": sorted({item["stable_id"] for sample in samples for item in sample.get("resolved_entities", [])
                                         if item.get("type", "").removeprefix("vim.") == "HostSystem" and item.get("stable_id")}),
            "presence_event_types": sorted({str(sample.get("event_type_id") or sample.get("event_type") or "") for sample in samples}),
            **({
                "alarm_names": sorted({name for sample in samples if (name := _alarm_name(sample))}),
                "alarm_event_ids": sorted({_alarm_event_id(sample) for sample in samples}),
            } if rule_id in _ALARM_RULES else {}),
            **({"vm_power_event_count": sum(vm_power_operation(sample) for sample in samples)} if rule_id == "COMPUTE-DEEP-001" else {}),
            **({"operation": identity_suffix, "failure_reason": failure_reason(max(samples, key=event_time))}
               if rule_id == "COMPUTE-DEEP-001" and identity_suffix == "migration" and samples else {}),
            "input_pointers": sorted({
                pointer for sample in samples for pointer in sample.get("input_pointers", [])
            }),
        },
    )


def event_observations(samples: list[dict[str, Any]], claims_by_rule=None) -> list[dict[str, Any]]:
    claims = claims_by_rule or {}
    result = []
    for sample in samples:
        rules = [
            rule_id for rule_id in HISTORY_RULE_IDS
            if rule_id != "NET-DEEP-001" and id(sample) not in claims.get(rule_id, ()) and matches_event(rule_id, sample)
        ]
        timestamp = event_time(sample)
        if not rules or timestamp is None:
            continue
        for entity in primary_entities(sample):
            result.append({
                "timestamp": timestamp, "entity": entity, "rule_ids": rules,
                "sample": sample, "evidence_kind": "event",
            })
    return result


def correlation_record(
    dataset: DeepDataset, observations: list[dict[str, Any]], window_seconds: int = 3600,
) -> DatasetRecord:
    grouped = defaultdict(list)
    for item in observations:
        grouped[item["entity"].stable_id].append(item)
    clusters = []
    for items in grouped.values():
        items.sort(key=lambda item: item["timestamp"])
        current = []

        def add_cluster(group):
            rules = sorted({rule for item in group for rule in item["rule_ids"]})
            domains = {rule.split("-", 1)[0] for rule in rules}
            if len(group) < 2 or len(domains) < 2:
                return
            def features(item):
                sample = item["sample"]
                result = {
                    token.casefold()
                    for token in re.findall(r"\bvmnic\d+\b|\bnaa\.[\da-f]+\b", event_message(sample), re.I)
                }
                if sample.get("asset_key"):
                    result.add(str(sample["asset_key"]).casefold())
                result.update(re.findall(r"\bopID[=:]([a-zA-Z0-9_.-]+)", event_message(sample)))
                return result
            # Same host and nearby time alone are not enough for a joint incident.
            if not any(
                features(left) & features(right)
                for index, left in enumerate(group)
                for right in group[index + 1:]
                if {rule.split("-", 1)[0] for rule in left["rule_ids"]}
                != {rule.split("-", 1)[0] for rule in right["rule_ids"]}
            ):
                return
            entity = group[0]["entity"]
            clusters.append({
                "entity_id": entity.stable_id, "entity_type": entity.type,
                "entity": entity.display_ref, "rule_ids": rules,
                "start": group[0]["timestamp"].isoformat().replace("+00:00", "Z"),
                "end": group[-1]["timestamp"].isoformat().replace("+00:00", "Z"),
                "event_count": len(group),
                "samples": [event_message(item["sample"]) for item in group[:10]],
                "evidence_kinds": sorted({item["evidence_kind"] for item in group}),
            })

        for item in items:
            if current and (item["timestamp"] - current[0]["timestamp"]).total_seconds() > window_seconds:
                add_cluster(current)
                current = []
            current.append(item)
        add_cluster(current)
    entity = DeepEntity(type="Environment", stable_id="historical-correlation", display_ref="本次环境")
    return _record(
        dataset, "HIST-DEEP-001", entity, [item["sample"] for item in observations],
        finding=bool(clusters), value={"cluster_count": len(clusters), "clusters": clusters},
        summary=(
            f"同一对象的不同类别异常在限定时间内共同出现 {len(clusters)} 组，尚不能据此确定因果。"
            if clusters else "没有形成可核实的跨类别关联证据，不能据此排除历史问题。"
        ),
        complete=False,
    )


def alarm_flip_records(
    dataset: DeepDataset, samples: list[dict[str, Any]], threshold: int = ALARM_FLIP_COUNT,
) -> list[DatasetRecord]:
    window = grading_window(dataset)
    grouped = defaultdict(list)
    for sample in samples:
        transition = alarm_transition(sample)
        stamp = event_time(sample)
        if not transition or transition[1] == transition[2] or grading_exclusion(stamp, window):
            continue
        for entity in primary_entities(sample):
            grouped[(entity.stable_id, transition[0])].append((entity, sample))
    records = []
    for (_object_id, alarm), entries in grouped.items():
        if len(entries) < threshold:
            continue
        entity = entries[0][0]
        matched = [entry[1] for entry in entries]
        records.append(_record(
            dataset, "CL-DEEP-010", entity, matched,
            finding=True,
            value={
                "alarm": alarm, "change_count": len(entries),
                "daily_counts": dict(Counter(str(item["timestamp"])[:10] for item in matched)),
            },
            summary=f"同一对象的一项告警在已保存事件中可核实 {len(entries)} 次状态变化，需要核查反复触发原因。",
            complete=bool(dataset.raw_events or dataset.event_analysis_inputs), identity_suffix=alarm,
        ))
    return records


def prepare_event_inputs(
    dataset: DeepDataset, alarm_threshold: int = ALARM_FLIP_COUNT,
    *, samples: list[dict[str, Any]] | None = None, claims_by_rule=None,
) -> tuple[DeepDataset, list[DatasetRecord]]:
    claims = claims_by_rule or {}
    if samples is None:
        samples = saved_event_samples(dataset)
        if not samples:
            return dataset, []
    copy = dataset.model_copy(deep=True)
    targets = [
        record for record in copy.records
        if record.kind in {"event", "task"}
        and record.metadata.get("rule_id") in HISTORY_RULE_IDS | {"HIST-DEEP-001"}
        and record.source.api.startswith("EventManager")
    ]
    target_ids = {id(record) for record in targets}
    copy.records = [record for record in copy.records if id(record) not in target_ids]
    query_partial = any(event_analysis_incomplete(dataset, item) for item in dataset.collection_log if item.get("action") == "event.history")
    if dataset.raw_events or dataset.event_analysis_inputs:
        complete = not query_partial
    else:
        counted = [
            record for record in targets
            if record.metadata.get("rule_id") != "HIST-DEEP-001"
        ]
        complete = bool(counted) and not query_partial and all(
            record.window.completeness == 1
            and not record.metadata.get("collection_degraded")
            and isinstance(record.value, (int, float))
            and len(record.metadata.get("event_samples") or []) >= record.value
            for record in counted
        )
    groups = defaultdict(list)
    for sample in samples:
        if event_time(sample) is None:
            continue
        for rule in HISTORY_RULE_IDS:
            if id(sample) not in claims.get(rule, ()) and matches_event(rule, sample):
                alarm = _alarm_name(sample).casefold() if rule == "CL-DEEP-007" else ""
                group = ("power" if vm_power_operation(sample) else "migration") if rule == "COMPUTE-DEEP-001" else alarm
                for entity in primary_entities(sample):
                    if rule != "COMPUTE-DEEP-001" or entity.type.removeprefix("vim.") == "VirtualMachine":
                        groups[(rule, entity.stable_id, group)].append((entity, sample))
    normalized = []
    populated = set()
    for (rule, object_id, group), entries in groups.items():
        entity = entries[0][0]
        matched = [entry[1] for entry in entries]
        normalized.append(_record(
            dataset, rule, entity, matched, finding=rule != "NET-DEEP-001",
            value=len(matched), summary=f"已保存事件中可核实该对象存在 {len(matched)} 条相关异常或链路状态记录。",
            complete=complete, identity_suffix=group,
        ))
        populated.add((rule, object_id))
    for original in targets:
        rule = original.metadata["rule_id"]
        if rule == "HIST-DEEP-001" or rule in claims or (rule, original.entity.stable_id) in populated:
            continue
        normalized.append(_record(
            dataset, rule, original.entity, [], finding=False, value=0,
            summary="已保存事件样本未核实到该类异常；未保存的历史范围仍需补充。",
            complete=complete and original.window.completeness == 1,
        ))
    normalized.extend(alarm_flip_records(dataset, samples, alarm_threshold))
    normalized.append(correlation_record(dataset, event_observations(samples, claims)))
    copy.records.extend(normalized)
    copy.collection_log = [*copy.collection_log, {
        "action": "analysis.event_normalization", "status": "partial" if not complete else "ok",
        "saved_event_count": len(samples), "normalized_record_count": len(normalized),
        "normal_drs_migration_count": sum(normal_drs_migration(item) for item in samples),
    }]
    return copy, normalized
