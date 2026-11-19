"""Group customer presentation without changing engineering findings."""
from __future__ import annotations

from collections import defaultdict

from vstacklens.deep.collection_window import instant
from vstacklens.deep.contracts import DeepCategory, DeepFinding, DeepOccurrence
from vstacklens.deep.occurrence_counts import merge_window_counts


_RANK = {"P1": 0, "P2": 1, "P3": 2}
_REPORT_ALIASES = {"CL-DEEP-007": "CL-DEEP-010"}
_ALARM_RULES = {"CL-DEEP-007", "CL-DEEP-010"}


def _alarm_key(finding):
    if len(finding.entities) != 1:
        return None
    names = {row.subobject_id for row in finding.occurrences if row.subobject_id}
    return (finding.entities[0].stable_id, tuple(sorted(names))) if names else None


def occurrence_range(items: list[DeepOccurrence]) -> tuple[str | None, str | None]:
    times = [stamp for item in items for value in (item.first_utc, item.last_utc) if (stamp := instant(value)) is not None]
    return (min(times).isoformat(), max(times).isoformat()) if times else (None, None)


def merge_occurrences(items: list[DeepOccurrence]) -> list[DeepOccurrence]:
    grouped = defaultdict(dict)
    for item in items:
        key = item.entity.stable_id, item.host.stable_id if item.host else "", item.subobject_id or item.object_name.casefold()
        grouped[key][item.model_dump_json(), tuple(item.event_ids)] = item
    merged = []
    for entries in grouped.values():
        rows = list(entries.values())
        if len(rows) == 1:
            merged.append(rows[0])
            continue
        first, last = occurrence_range(rows)
        event_ids = sorted({key for row in rows for key in row.event_ids})
        counts = [row.count for row in rows if row.count is not None and not row.event_ids]
        peaks = [row.peak for row in rows if row.peak is not None]
        units = {row.unit for row in rows if row.peak is not None}
        versions = defaultdict(dict)
        for row in rows:
            for field, value in row.versions.items():
                versions[field][value] = None
        merged.append(rows[0].model_copy(update={
            "first_utc": first, "last_utc": last, "count": len(event_ids) + sum(counts) if event_ids or counts else None,
            "event_ids": event_ids,
            "count_window": merge_window_counts([row.count_window for row in rows], total=len(event_ids) + sum(counts)),
            "peak": max(peaks) if peaks and len(units) == 1 else None,
            "unit": next(iter(units)) if len(units) == 1 else "",
            "versions": {field: "、".join(values) for field, values in versions.items()},
            "task_errors": list(dict.fromkeys(error for row in rows for error in row.task_errors)),
            "comparison_rows": list(dict.fromkeys(detail for row in rows for detail in row.comparison_rows)),
        }))
    return merged


def customer_groups(findings: list[DeepFinding]) -> list[DeepFinding]:
    # The two alarm checks cover the same object in two ways. Keep the
    # strongest result for that object before grouping unrelated objects.
    alarm_grades = {}
    for finding in findings:
        if finding.rule_id in _ALARM_RULES and finding.still_present is not False and len(finding.entities) == 1:
            key = _alarm_key(finding)
            grade = alarm_grades.get(key)
            if key is not None and _RANK.get(finding.display_priority, 99) < _RANK.get(grade, 99):
                alarm_grades[key] = finding.display_priority
    groups = defaultdict(list)
    for finding in findings:
        rule = _REPORT_ALIASES.get(finding.rule_id, finding.rule_id)
        kind = finding.title if rule in {"COMPUTE-DEEP-001", "TASK-DEEP-001", "NET-DEEP-004"} else ""
        if finding.presentation_group == "task_window":
            kind = finding.finding_id
        priority = finding.display_priority if finding.still_present is not False else None
        if finding.rule_id in _ALARM_RULES and len(finding.entities) == 1 and finding.still_present is not False:
            priority = alarm_grades.get(_alarm_key(finding), priority)
        key = (rule, finding.still_present, kind, priority) if finding.category != DeepCategory.TREND else (finding.finding_id, None, "", None)
        groups[key].append(finding)
    output, replacements = [], {}
    for (rule, _present, _kind, priority), group in groups.items():
        if group[0].category == DeepCategory.TREND:
            output.extend(item.model_copy() for item in group)
            continue
        representative = min(group, key=lambda item: _RANK.get(item.display_priority, 99))
        preferred = next((item for item in group if item.rule_id == rule), representative)
        occurrences = merge_occurrences([
            row.model_copy(update={"display_priority": priority, "subobject_id": "" if rule in _ALARM_RULES else row.subobject_id})
            for item in group for row in item.occurrences
        ])
        first, last = occurrence_range(occurrences)
        entities = list({entity.stable_id: entity for item in group for entity in item.entities}.values())
        evidence = list({ref.ref: ref for item in group for ref in item.evidence}.values())
        methods = {item.presence_method for item in group}
        for item in group:
            replacements[item.finding_id] = representative.finding_id
        output.append(representative.model_copy(update={
            "rule_id": preferred.rule_id, "title": preferred.title, "display_priority": priority,
            "entities": entities, "evidence": evidence, "occurrences": occurrences,
            "related_occurrences": list({row.model_dump_json(): row for item in group for row in item.related_occurrences}.values()),
            "first_occurred_utc": first or representative.first_occurred_utc,
            "last_occurred_utc": last or representative.last_occurred_utc,
            "presence_method": next(iter(methods)) if len(methods) == 1 else "",
            "related_findings": [row for item in group for row in item.related_findings],
        }))
    for finding in output:
        if not finding.related_findings:
            continue
        related = {}
        for row in finding.related_findings:
            target = replacements.get(row.get("finding_id"), row.get("finding_id"))
            if target and target != finding.finding_id:
                related[target] = {**row, "finding_id": target}
        finding.related_findings = list(related.values())
    return output
