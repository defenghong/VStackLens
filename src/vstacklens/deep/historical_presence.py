"""Retain the observed time range and inspection-time state of findings."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from vstacklens.deep.collection_window import grading_window, instant
from vstacklens.deep.contracts import DatasetRecord, DeepCategory, DeepOccurrence, DeepResultStatus, DeepSource, DeepWindow
from vstacklens.deep.host_preflight import field
from vstacklens.deep.kb_inventory import InventoryFacts
from vstacklens.deep.kb_rules import event_id
from vstacklens.deep.migration_presence import MigrationHistory
from vstacklens.deep.presence import Presence, assess_presence, recovery_note
from vstacklens.deep.occurrence_counts import window_counts
from vstacklens.deep.uplink_redundancy import distributed_names, redundancy_occurrences


ALARM_RULES = {"CL-DEEP-007", "CL-DEEP-010"}
_ALARM_PRIORITY = {"red": "P2", "critical": "P2", "high": "P2", "yellow": "P3", "warning": "P3", "medium": "P3", "low": "P3"}
_KNOWN_ALARMS = _ALARM_PRIORITY.keys() | {"green", "gray"}


def collect_alarm_snapshot(owner, content, dataset_id, stamp, stop):
    states = field(field(content, "rootFolder"), "triggeredAlarmState")
    if not isinstance(states, (list, tuple)):
        return []
    rows, names = [], {}
    complete = True
    for state in owner._track_objects("alarm.current", states):
        if stop():
            complete = False
            break
        target, alarm = field(state, "entity"), field(state, "alarm")
        alarm_id = field(alarm, "_moId")
        if alarm_id and alarm_id in names:
            name = names[alarm_id]
        else:
            name = str(field(field(alarm, "info"), "name", "") or "")
            if alarm_id:
                names[alarm_id] = name
        status = str(field(state, "overallStatus", "") or "").casefold()
        if not target or not name or status not in _KNOWN_ALARMS:
            complete = False
            continue
        entity = owner._entity(target, type(target).__name__)
        seen = field(state, "time")
        rows.append({
            "object_id": entity.stable_id, "name": name, "status": status,
            "active": status in _ALARM_PRIORITY and field(state, "disabled") is not True,
            "timestamp": seen.isoformat() if isinstance(seen, datetime) and seen.tzinfo else None,
        })
    return [DatasetRecord(
        record_id="current-triggered-alarms", dataset_id=dataset_id, kind="inventory",
        entity=owner._environment_entity(), collected_at_utc=stamp,
        source=DeepSource(api="rootFolder.triggeredAlarmState", collected_at_utc=stamp),
        selector={"inventory_kind": "triggered_alarms"},
        window=DeepWindow(start=stamp, end=stamp, sample_count=len(rows), completeness=float(complete)),
        value={"coverage_complete": complete, "alarms": rows},
        raw_pointer="inventory/inventory.ndjson#current-triggered-alarms",
    )]


def alarm_snapshot(dataset):
    return next((r.value for r in dataset.records if r.selector.get("inventory_kind") == "triggered_alarms"), {})


def alarm_state(snapshot, entity_id, names):
    names = {name.casefold() for name in names if name}
    if not names or not isinstance(snapshot, dict):
        return None, None
    matching = [
        row for row in snapshot.get("alarms", [])
        if row.get("object_id") == entity_id and str(row.get("name", "")).casefold() in names
    ]
    if any(row.get("active") is True for row in matching):
        return True, matching
    known_inactive = {str(row.get("name", "")).casefold() for row in matching if row.get("active") is False}
    if snapshot.get("coverage_complete") is True or names <= known_inactive:
        return False, matching
    return None, matching


def _occurrence(evidence, record, count_end=None):
    metadata = record.metadata if record else {}
    task_times = [
        parsed for task in metadata.get("failed_tasks") or []
        if isinstance(task, dict) and (parsed := instant(task.get("timestamp"))) is not None
    ]
    event_times = [
        parsed for sample in (metadata.get("event_samples") or evidence.value_summary.get("event_samples") or [])
        if isinstance(sample, dict) and (parsed := instant(sample.get("timestamp"))) is not None
    ]
    times = [stamp for key in ("occurrence_first_utc", "occurrence_last_utc") if (stamp := instant(metadata.get(key))) is not None]
    if evidence.window.sample_count and (evidence.source.api == "Saved event evidence" or evidence.window.start == evidence.window.end):
        times.extend(stamp for value in (evidence.window.start, evidence.window.end) if (stamp := instant(value)) is not None)
    times.extend(task_times or event_times)
    value = evidence.value_summary.get("value")
    values = value if isinstance(value, dict) else {}
    count = next((
        number for number in (values.get("count"), values.get("occurrence_count"), values.get("change_count"),
                              values.get("failed_count"), value, evidence.window.sample_count)
        if type(number) is int and number > 0
    ), None)
    versions = {key: str(values[key]) for key in ("driver", "driver_version", "firmware_version") if values.get(key)}
    peak = values.get("peak_latency_ms")
    peak = peak if type(peak) in {int, float} else None
    label = values.get("task_label")
    target = f"{label}（{evidence.entity.display_ref}）" if label else str(values.get("nic") or values.get("storage_or_device") or evidence.entity.display_ref)
    detail = metadata.get("failure_reason", "")
    counts = values.get("count_window") or {}
    occurrence_times = task_times or event_times
    if not counts and count_end and count == len(occurrence_times):
        counts = window_counts(occurrence_times, count_end)
    if values.get("link_down_evidence"):
        detail = "同一网卡有同时段断链记录"
    return DeepOccurrence(
        entity=evidence.entity, object_name=target,
        first_utc=min(times).isoformat() if times else None, last_utc=max(times).isoformat() if times else None,
        count=count, peak=peak, unit="ms" if peak is not None else "", versions=versions,
        count_window=counts,
        event_ids=metadata.get("alarm_event_ids") or [], detail=detail,
    )


def _alarm_names(ref, record) -> tuple[str, ...]:
    names = set(record.metadata.get("alarm_names", [])) if record else set()
    value = ref.value_summary.get("value")
    if isinstance(value, dict) and value.get("alarm"):
        names.add(str(value["alarm"]))
    return tuple(sorted({name.casefold() for name in names if name}))


def _time_range(occurrences):
    times = [stamp for item in occurrences for value in (item.first_utc, item.last_utc) if (stamp := instant(value)) is not None]
    return (min(times).isoformat(), max(times).isoformat()) if times else (None, None)


def _legacy_state(rule_id, object_id, entries, inventory, alarms, names):
    if rule_id in ALARM_RULES:
        return "state:alarm_triggered", alarm_state(alarms, object_id, names)
    target = entries[0][0].entity
    host_ids = {value for _, record in entries if record for value in record.metadata.get("presence_host_ids", ())}
    host = target if target.type.removeprefix("vim.") == "HostSystem" else inventory.host(next(iter(host_ids))) if len(host_ids) == 1 else None
    event_types = {event_id(value) for _, record in entries if record for value in record.metadata.get("presence_event_types", ())}
    if rule_id == "CL-DEEP-002" and (host or target.type.removeprefix("vim.") == "ClusterComputeResource"):
        return "state:host_ha", inventory.current_state("host_ha", host, target, "")
    if rule_id == "NET-DEEP-002" and event_types and all(value.startswith(("hostconnectionlost", "hostcnxfailed")) for value in event_types):
        return "state:host_not_connected", inventory.current_state("host_not_connected", host, target, "")
    if rule_id in {"STO-DEEP-001", "STO-DEEP-002"} and target.type.removeprefix("vim.") == "Datastore" and host:
        return "state:datastore_inaccessible", inventory.current_state("datastore_inaccessible", host, target, target.display_ref)
    return "recent", (None, None)


def _project_task_case(finding, record):
    metadata = record.metadata
    occurrences = [DeepOccurrence.model_validate(row) for row in record.value["task_occurrences"]]
    present = metadata["task_present"]
    kind = metadata["task_disposition"]
    count = record.value["failed_count"]
    operations = metadata["task_operation_count"]
    symptom = f"这个时段内有 {operations:,} 类操作共失败 {count:,} 次。"
    if kind != "task_window":
        symptom = f"同一任务与对象组合累计记录 {count:,} 次失败。"
    return finding.model_copy(update={
        "finding_id": finding.finding_id if present else finding.finding_id + "-attention",
        "title": metadata["task_title"], "meaning": metadata["task_meaning"], "verification_guidance": metadata["task_advice"],
        "fact": symptom, "finding": symptom, "presentation_group": kind,
        "history_state": "历史操作记录" if kind == "task_window" else "历史失败记录",
        "presence_method": "recent" if present else "ended",
        "still_present": present, "display_priority": "P3" if present else None,
        "entities": list({row.entity.stable_id: row.entity for row in occurrences}.values()), "occurrences": occurrences,
        "first_occurred_utc": metadata["occurrence_first_utc"], "last_occurred_utc": metadata["occurrence_last_utc"],
    })


def classify_findings(dataset, findings, results, *, event_samples=(), history_dataset=None):
    window = grading_window(dataset)
    end = window[1] if window else None
    alarm_inventory = alarm_snapshot(dataset)
    alarm_pointer = next((row.raw_pointer for row in dataset.records if row.selector.get("inventory_kind") == "triggered_alarms"), "")
    inventory = InventoryFacts(dataset)
    migrations = MigrationHistory(history_dataset if history_dataset is not None else dataset, event_samples, end)
    lookup = {record.raw_pointer: record for record in dataset.records if record.raw_pointer}
    active, attention, diagnostics = [], [], []
    replacements = {}
    for finding in findings:
        if finding.rule_id == "TASK-DEEP-001" and finding.evidence:
            record = lookup.get(finding.evidence[0].raw_pointer)
            if record and record.metadata.get("task_disposition") in {"automatic", "manual", "task_window"}:
                item = _project_task_case(finding, record)
                (active if item.still_present else attention).append(item)
                replacements[finding.finding_id] = [item.finding_id]
                continue
        if finding.still_present is not None or finding.category == DeepCategory.TREND:
            active.append(finding)
            continue
        if finding.category == DeepCategory.CURRENT_RISK:
            occurrences = [DeepOccurrence(entity=entity) for entity in finding.entities]
            from_window = any(ref.kind in {"perf", "vsan_perf"} and ref.window.start != ref.window.end for ref in finding.evidence)
            presentation = {"presence_method": "window_observation" if from_window else "state:snapshot"}
            if finding.rule_id in {"STO-DEEP-003", "HARD-DEEP-001", "NET-DEEP-005"}:
                occurrences = [
                    DeepOccurrence(entity=ref.entity, object_name=str(ref.selector["scope_item"]),
                                   subobject_id=str(ref.selector["scope_item"]), detail=ref.value_summary.get("summary") or "")
                    for ref in finding.evidence if ref.selector.get("scope_item")
                ] or occurrences
            if finding.rule_id == "NET-DEEP-003":
                occurrences = redundancy_occurrences(finding, distributed_names(dataset)) or occurrences
            if finding.rule_id == "NET-DEEP-004":
                from vstacklens.deep.network_drift import NETWORK_FINDING_COPY

                comparisons = [
                    value for ref in finding.evidence
                    if isinstance(value := ref.value_summary.get("value"), dict) and "drift_occurrence" in value
                ]
                occurrences = [
                    DeepOccurrence.model_validate(value["drift_occurrence"]) for value in comparisons
                ] or occurrences
                if comparisons and (profile := NETWORK_FINDING_COPY.get(comparisons[0].get("drift_kind"))):
                    title, priority, meaning, advice = profile
                    presentation.update(title=title, display_priority=priority, meaning=meaning, verification_guidance=advice)
                elif comparisons:
                    presentation["display_priority"] = "P2" if any(value.get("carries_vsan") for value in comparisons) else "P3"
            active.append(finding.model_copy(update={
                "still_present": True,
                "occurrences": occurrences,
                **presentation,
            }))
            continue
        groups = defaultdict(list)
        for evidence in finding.evidence:
            record = lookup.get(evidence.raw_pointer)
            names = _alarm_names(evidence, record) if finding.rule_id in ALARM_RULES else ()
            operation = ""
            if finding.rule_id == "COMPUTE-DEEP-001" and record:
                operation = record.metadata.get("operation") or ("power" if record.metadata.get("vm_power_event_count") else "")
            groups[evidence.entity.stable_id, names, operation].append((evidence, record))
        partitions = defaultdict(list)
        for (object_id, names, operation), entries in groups.items():
            refs = [ref for ref, _ in entries]
            occurrences = [row for row in finding.occurrences if row.entity.stable_id == object_id]
            if not occurrences:
                occurrences = [_occurrence(ref, record, end) for ref, record in entries]
            first, last = _time_range(occurrences)
            mode, state = _legacy_state(finding.rule_id, object_id, entries, inventory, alarm_inventory, names)
            assessed = assess_presence(mode, (instant(first), instant(last)), end, state=state)
            if operation == "migration":
                assessed = migrations.assess(object_id, first, last)
            if finding.rule_id == "NET-LOG-001" and finding.display_priority is None:
                assessed = Presence(False, "driver_log_history", instant(first), instant(last))
            # A historical claim needs an occurrence time, even if a present
            # snapshot of the object is available.
            present = assessed.present if last else None
            priority = finding.display_priority
            if present is True and assessed.method == "state:alarm_triggered":
                current_alarms = [row for row in assessed.observed if row.get("active") is True]
                grades = [_ALARM_PRIORITY.get(str(row.get("status") or "").casefold()) for row in current_alarms]
                priority = min((grade for grade in grades if grade), default=None)
                if priority is None:
                    present = None
                else:
                    first_ref = refs[0]
                    refs[0] = first_ref.model_copy(update={
                        "value_summary": {**first_ref.value_summary, "native_alarm_states": current_alarms},
                        "derivation": [*first_ref.derivation, *([alarm_pointer] if alarm_pointer else [])],
                    })
            diagnostics.append({
                "finding_id": finding.finding_id, "rule_id": finding.rule_id, "object_id": object_id,
                **assessed.diagnostic(), "still_present": present,
                **({"alarm_names": list(names)} if names else {}),
            })
            if present is not None:
                note, recovery_utc = recovery_note(assessed), None
                if assessed.method == "driver_log_history":
                    value = refs[0].value_summary.get("value") or {}
                    count = value.get("recent_occurrence_count")
                    note = f"最近 7 天记录 {count} 次报错，未达到定级条件。" if type(count) is int else "最近 7 天的报错次数资料不足。"
                if assessed.method == "migration_success_after_failure":
                    note, recovery_utc = "之后已成功迁移", assessed.observed["success_utc"]
                if note:
                    occurrences = [row.model_copy(update={"recovery_note": note, "recovery_utc": recovery_utc}) for row in occurrences]
                if names and len(names) == 1:
                    occurrences = [row.model_copy(update={"subobject_id": names[0]}) for row in occurrences]
                partitions[present, operation, priority, assessed.method].append((refs, occurrences))
        replacements[finding.finding_id] = []
        for (present, operation, priority, method), members in partitions.items():
            evidence = [ref for refs, _ in members for ref in refs]
            occurrences = [row for _, rows in members for row in rows]
            first, last = _time_range(occurrences)
            identifier = finding.finding_id if present else finding.finding_id + "-attention"
            if len(partitions) > 1:
                identifier += f"-{len(replacements[finding.finding_id])}"
            entities = list({ref.entity.stable_id: ref.entity for ref in evidence}.values())
            title = finding.title
            if operation == "power":
                title = "虚拟机电源操作失败"
                identifier += "-power"
            projected = finding.model_copy(update={
                "finding_id": identifier, "title": title, "entities": entities, "evidence": evidence, "still_present": present,
                "display_priority": priority if present else None, "presence_method": method,
                "first_occurred_utc": first, "last_occurred_utc": last, "occurrences": occurrences,
            })
            (active if present else attention).append(projected)
            replacements[finding.finding_id].append(identifier)
    for result in results:
        if not result.finding_ids:
            continue
        result.finding_ids = list(dict.fromkeys(
            identifier for original in result.finding_ids for identifier in replacements.get(original, [original])
        ))
        if not result.finding_ids and result.status == DeepResultStatus.FINDING:
            result.status = DeepResultStatus.INSUFFICIENT_DATA
            result.reason = "发生时间、当前状态或后续结果资料不足。"
    return active, attention, diagnostics
