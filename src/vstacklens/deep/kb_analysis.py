"""Evaluate data-backed knowledge rules before the legacy signal checks."""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from vstacklens.deep.collection_window import HistoricalExclusions, grading_exclusion, instant
from vstacklens.deep.contracts import (
    ConfidenceClass, DeepCategory, DeepEntity, DeepFinding, DeepOccurrence, DeepRelatedOccurrence, DeepResultStatus, DeepRuleResult,
    DeepSource, DeepWindow, EvidenceReference, FindingScope, ScopeType, finding_id, now_utc_iso,
)
from vstacklens.deep.kb_evidence import Observation, ObservationContext, event_observation, log_observations, target_name
from vstacklens.deep.kb_inventory import InventoryFacts
from vstacklens.deep.kb_rules import KnowledgePack, KnowledgeRule, event_alias, event_id, load_knowledge_pack, log_category
from vstacklens.deep.kb_uplinks import UPLINK_FACTS, UplinkHistory
from vstacklens.deep.host_incidents import ANCHOR_RULES, HostIncidents
from vstacklens.deep.presence import RECENT_INTERVAL, Presence, assess_presence, recovery_note
from vstacklens.deep.occurrence_counts import window_counts


TASK_PATTERNS = {
    "enter_maintenance": re.compile(r"enter\s*maintenance", re.I),
    "vmotion": re.compile(r"vmotion|migrate|relocate", re.I),
    "power_on": re.compile(r"power\s*on|startvirtualmachine", re.I),
}
MIN_TIME = datetime.min.replace(tzinfo=UTC)


@dataclass(slots=True)
class Hit:
    row: Observation
    name: str
    value: float | None = None
    facts: dict = field(default_factory=dict)


@dataclass(slots=True)
class Candidate:
    rule: KnowledgeRule
    scope: tuple[str, str]
    target: DeepEntity
    hits: list[Hit]
    priority: str | None
    reason: str
    metrics: dict
    presence: Presence | None = None


@dataclass(slots=True)
class KnowledgeAnalysis:
    results: list[DeepRuleResult] = field(default_factory=list)
    findings: list[DeepFinding] = field(default_factory=list)
    historical_attention: list[DeepFinding] = field(default_factory=list)
    excluded_events: set = field(default_factory=set)
    excluded_logs: set = field(default_factory=set)
    event_claims: dict[str, set] = field(default_factory=lambda: defaultdict(set))
    log_claims: dict[str, set] = field(default_factory=lambda: defaultdict(set))
    diagnostics: dict = field(default_factory=dict)
    incident_diagnostics: dict = field(default_factory=dict)


def _identifiers(rule: KnowledgeRule) -> set[str]:
    return {event_id(name) for name in (
        *rule.ids, *(rule.params.get("start_ids") or ()),
        *(rule.params.get("clear_ids") or ()), *(rule.params.get("timeout_ids") or ()),
    )}


def _match(rule: KnowledgeRule, row: Observation, identifiers: set[str]) -> Hit | None:
    matched = rule.pattern.search(row.text) if rule.pattern and row.text else None
    if not matched and event_id(row.identifier) not in identifiers:
        return None
    captures = matched.groupdict() if matched else {}
    try:
        value = float(captures["value"]) if captures.get("value") is not None else None
    except ValueError:
        value = None
    return Hit(row, target_name(row, rule.group_by, captures.get("object") or ""), value)


def _scope(rule: KnowledgeRule, hit: Hit, inventory: InventoryFacts):
    host = hit.row.host
    if rule.group_by == "cluster":
        cluster = hit.row.cluster
        if cluster is None and host and (identifier := inventory.host_clusters.get(host.stable_id)):
            cluster = inventory.clusters.get(identifier)
        return ((cluster.stable_id, ""), cluster) if cluster else None
    if host is None:
        return None
    if rule.group_by == "host" or rule.id == "KB-NET-008" and not hit.name:
        return (host.stable_id, ""), host
    if not hit.name:
        return None
    shared = inventory.datastore(hit.name) if rule.group_by in {"host+datastore", "host+device", "host+object"} else None
    if shared is None and rule.group_by == "host+device" and hit.name.casefold().startswith(("naa.", "eui.", "t10.")):
        shared = DeepEntity(type="StorageDevice", stable_id=f"device:{hit.name.casefold()}", display_ref=hit.name)
    if shared is None and rule.group_by == "object":
        shared = hit.row.target_entity
    key = (host.stable_id, shared.stable_id if shared else hit.name.casefold())
    if shared:
        return key, shared
    opaque = hashlib.sha256(f"{host.stable_id}|{hit.name.casefold()}".encode()).hexdigest()[:16]
    return key, DeepEntity(type="Object", stable_id=f"knowledge-object:{opaque}", display_ref=hit.name)


def _deduplicate(hits: list[Hit]) -> list[Hit]:
    ordered = sorted(hits, key=lambda item: item.row.stamp or MIN_TIME)
    previous = {}
    seen = set()
    result = []
    for hit in ordered:
        row = hit.row
        identity = row.source.startswith("log:"), row.identity
        if row.identity is not None and identity in seen:
            continue
        if row.identity is not None:
            seen.add(identity)
        if row.stamp and row.identifier and row.host:
            key = row.host.stable_id, event_alias(row.identifier), hit.name.casefold()
            earlier = previous.get(key)
            if earlier and (row.stamp - earlier).total_seconds() <= 5:
                continue
            previous[key] = row.stamp
        result.append(hit)
    return result


def _count_daily(stamps: list[datetime]) -> int:
    window = deque()
    largest = 0
    for stamp in stamps:
        while window and stamp - window[0] > timedelta(days=1):
            window.popleft()
        window.append(stamp)
        largest = max(largest, len(window))
    return largest


def _pair_ids(rule):
    return tuple(
        {event_alias(name) for name in rule.params.get(field, ())}
        for field in ("start_ids", "clear_ids", "timeout_ids")
    )


def _occurrence_hits(rule, hits):
    if rule.evaluator != "pair":
        return hits
    start, _, timeout = _pair_ids(rule)
    return [hit for hit in hits if event_alias(hit.row.identifier) in start | timeout]


def _pair(rule, hits, inspection_end, state):
    start, clear, timeout = _pair_ids(rule)
    starts = []
    pending_first = pending_last = None
    durations = []
    timed_out = False
    for hit in hits:
        stamp, name = hit.row.stamp, event_alias(hit.row.identifier)
        if name in timeout:
            timed_out = True
        if not stamp:
            continue
        if name in start:
            starts.append(stamp)
            pending_first = pending_first or stamp
            pending_last = stamp
        if name in clear and pending_first is not None:
            durations.append((stamp - pending_first).total_seconds())
            pending_first = pending_last = None
    unresolved = False
    if pending_last is not None:
        unresolved = state[0] if state[0] is not None else assess_presence("recent", [pending_last], inspection_end).present
    return {
        "count": len(starts), "count_24h_max": _count_daily(starts), "timed_out": timed_out,
        "unresolved": unresolved, "max_duration_s": max(durations, default=None),
    }


def _predicate(name, args, hits, context, inventory):
    if name == "host_rule_hit":
        hosts = {hit.row.host.stable_id for hit in hits if hit.row.host}
        return any(context.host_matches.get((args[0], host)) for host in hosts) if hosts else None
    if name == "near_event":
        return any(context.near(args[0], hit.row, hit.name, args[1]) for hit in hits)
    if name == "task_failed":
        candidates = []
        for hit in hits:
            if hit.row.host:
                for alias in (hit.name, hit.row.host.stable_id, hit.row.host.display_ref):
                    candidates.extend(inventory.tasks.get(alias.casefold(), ()))
        if any(not grading_exclusion(instant(task.get("timestamp")), context.grading_window)
               and TASK_PATTERNS[args[0]].search(str(task.get("name", ""))) for task in candidates):
            return True
        return False if inventory.task_history_available else None
    if name == "object_name_in":
        names = {item.casefold() for item in args[0]}
        return any(hit.name.casefold() in names for hit in hits)
    if name == "event_is":
        identifiers = {event_id(item) for item in args[0]}
        return any(event_id(hit.row.identifier) in identifiers for hit in hits)
    if name == "adapter_driver_in":
        known = {str(hit.facts.get("driver", "")).casefold() for hit in hits} - {""}
        return bool(known & {item.casefold() for item in args[0]}) if known else None
    return None


def _config_hits(rule, inventory):
    incomplete_objects = set()
    unresolved = 0
    hits = []
    for record, device in inventory.hardware:
        driver = str(device.get("driver_name") or "")
        wanted = rule.config.get("driver")
        name = str(device.get("physical_nic") or device.get("object_name") or device.get("pci_address") or "")
        scope = record.entity.stable_id, name.casefold() if rule.group_by != "host" else ""
        if wanted and driver.casefold() != wanted.casefold():
            if not driver:
                if name or rule.group_by == "host":
                    incomplete_objects.add(scope)
                else:
                    unresolved += 1
            continue
        version = inventory.host_facts.get(record.entity.stable_id, {}).get("version")
        values = {"driver_version": device.get("driver_version"), "firmware_version": device.get("firmware_version"), "esxi_version": version}
        constraints = [condition.matches(values[key]) for key, condition in rule.config.items() if key != "driver"]
        if False in constraints:
            continue
        if None in constraints:
            if name or rule.group_by == "host":
                incomplete_objects.add(scope)
            else:
                unresolved += 1
            continue
        facts = {"driver": driver, **values}
        feature = " ".join(str(value) for value in facts.values() if value)
        hits.append(Hit(Observation(
            "config", instant(record.collected_at_utc), feature, host=record.entity,
            pointer=record.raw_pointer, record=record,
        ), name, facts={"matched": True, **facts}))
    return hits, incomplete_objects, not inventory.hardware, unresolved


def _health_hits(rule, dataset):
    checks = {name.casefold() for name in rule.checks}
    records = [record for record in dataset.records if record.kind == "vsan_health"]
    incomplete_objects = set()
    applicable = not records
    hits = []
    for record in records:
        value = record.value if isinstance(record.value, dict) else {}
        if value.get("status") == "not_applicable":
            continue
        applicable = True
        usable = False
        for item in value.get("checks") or []:
            names = {str(item.get(key) or "").casefold() for key in ("name", "test_id")}
            if not names & checks:
                continue
            status = str(item.get("status") or "").casefold()
            if status not in {"red", "yellow", "green"}:
                continue
            usable = True
            name = str(item.get("name") or item.get("test_id") or "")
            hits.append(Hit(Observation(
                "vsan_health", instant(record.window.end), name, cluster=record.entity,
                identifier=str(item.get("test_id") or ""), pointer=record.raw_pointer, record=record,
            ), name, facts={"status": status}))
        if not usable:
            incomplete_objects.add((record.entity.stable_id, ""))
    return hits, incomplete_objects, not records, applicable


def _candidate(rule, scope, target, hits, context, inventory):
    selected = []
    unknown_exclusion = False
    excluded = Counter()
    conditions = [*rule.exclusions, *(condition for _, condition in rule.levels)]
    uplink_check = any(condition.names & UPLINK_FACTS for condition in conditions)
    uplinks = {}
    for hit in hits:
        facts = {**inventory.predicates(hit.row.host, hit.name), **hit.facts}
        facts["in_maintenance"] = context.maintenance_at(hit.row)
        if uplink_check:
            uplink = context.uplinks.describe(hit.row, hit.name)
            if rule.id == "KB-NET-005":
                uplink["current_connectivity_down"] = context.uplinks.current_connectivity(hit.row)
            uplinks[id(hit.row)] = uplink
            facts.update({name: uplink.get(name) for name in UPLINK_FACTS})
        calls = lambda name, *args: _predicate(name, args, [hit], context, inventory)
        exclusions = [condition.test(facts, calls) for condition in rule.exclusions]
        if True in exclusions:
            excluded["rule_exclusion"] += 1
            continue
        floors = rule.params.get("floor_by_media", {})
        floor = floors.get("ssd", floors.get("default")) if facts.get("media_ssd") is True else floors.get("default")
        floor = rule.params.get("floor", floor)
        if floor is not None and (hit.value is None or hit.value < floor):
            excluded["missing_value" if hit.value is None else "below_floor"] += 1
            continue
        if None in exclusions:
            unknown_exclusion = True
            excluded["unknown_context"] += 1
            continue
        selected.append(Hit(hit.row, hit.name, hit.value, facts))
    selected = _deduplicate(selected)
    if rule.id == "KB-NET-008":
        selected = list({hit.row.stamp: hit for hit in selected}.values())
    evidence_counts = {"matched_input_count": len(hits), "exclusions": dict(excluded)}
    if uplinks:
        examples = [(row, uplinks[id(row)]) for row in (hit.row for hit in hits) if uplinks[id(row)].get("link_down_event")]
        evidence_counts["uplink_evidence"] = {
            "samples": [{**detail, "source": row.proof()} for row, detail in examples[:3]],
            "host_wide_down_count": sum(detail.get("host_wide_link_down", False) for _, detail in examples),
            "vmnic_never_up": next(iter(uplinks.values())).get("vmnic_never_up"),
            "vmnic_is_uplink": next(iter(uplinks.values())).get("vmnic_is_uplink"),
        }
    host_rule_ids = set().union(*(condition.host_rules for condition in conditions))
    if host_rule_ids:
        evidence_counts["host_rule_hit"] = _host_rule_evidence(host_rule_ids, hits, context)
    if not selected:
        reason = "insufficient_context" if unknown_exclusion or excluded["missing_value"] else "below_threshold_or_excluded"
        return Candidate(
            rule, scope, target, [], None, reason, evidence_counts,
            Presence(None, "no_qualified_occurrence", None, None),
        )
    values = [hit.value for hit in selected if hit.value is not None]
    stamps = [hit.row.stamp for hit in selected if hit.row.stamp]
    metrics = {**evidence_counts, "count": len(selected), "max": max(values, default=None), "count_24h_max": _count_daily(stamps)}
    state = (None, None)
    if rule.still_present.startswith("state:"):
        state = inventory.current_state(rule.still_present.removeprefix("state:"), selected[0].row.host, target, selected[0].name)
    inspection_end = context.grading_window[1] if context.grading_window else None
    occurrences = _occurrence_hits(rule, selected)
    if any("count_7d" in condition.names for _, condition in rule.levels):
        metrics["count_window"] = window_counts((hit.row.stamp for hit in occurrences), inspection_end)
        metrics["count_7d"] = metrics["count_window"].get("count")
    if rule.id == "KB-NET-008":
        recent = (inspection_end - RECENT_INTERVAL, inspection_end) if inspection_end else None
        metrics["recent_link_down"] = any(
            re.fullmatch(r"vmnic[0-9]+", hit.name) and recent and recent[0] <= hit.row.stamp <= recent[1]
            and context.uplinks.recent_link_down(hit.row.host, hit.name, hit.row.stamp, recent)
            for hit in selected
        )
        metrics["nic_grouping"] = selected[0].facts.get("nic_grouping")
    presence = assess_presence(rule.still_present, (hit.row.stamp for hit in occurrences), inspection_end, state=state)
    if rule.evaluator == "pair":
        metrics.update(_pair(rule, selected, inspection_end, state))
    estimated_only = False
    if uplinks:
        counts = [(uplinks[id(hit.row)]["uplinks_left"], uplinks[id(hit.row)]["basis"])
                  for hit in selected if uplinks[id(hit.row)].get("link_down_event")]
        if counts:
            left, basis = min(counts, key=lambda item: (item[0], "按 1 处理" in item[1]))
            metrics.update(uplinks_left=left, uplinks_left_basis=basis)
            estimated_only = "按 1 处理" in basis
    facts = dict(selected[0].facts)
    if rule.id == "KB-NET-005" and facts.get("current_connectivity_down") is True:
        presence = Presence(True, "state:network_connectivity", presence.first, presence.last, True)
    if rule.evaluator == "health_status":
        facts["status"] = min((hit.facts["status"] for hit in selected), key={"red": 0, "yellow": 1, "green": 2}.get)
    calls = lambda name, *args: _predicate(name, args, selected, context, inventory)
    uncertain = unknown_exclusion
    for priority, condition in rule.levels:
        if estimated_only and priority in {"P1", "P2"} and "uplinks_left" in condition.names:
            continue
        matched = condition.test({**facts, **metrics}, calls)
        if matched is True:
            return Candidate(rule, scope, target, selected, priority, "matched", metrics, presence)
        uncertain |= matched is None
    reason = "explanation" if not rule.levels else "insufficient_context" if uncertain else "below_threshold"
    return Candidate(rule, scope, target, selected, None, reason, metrics, presence)


def _host_rule_evidence(rule_ids, hits, context):
    hosts = {hit.row.host.stable_id for hit in hits if hit.row.host}
    evidence = {}
    for rule_id in sorted(rule_ids):
        matches = _deduplicate([hit for host in hosts for hit in context.host_matches.get((rule_id, host), ())])
        stamps = [hit.row.stamp for hit in matches if hit.row.stamp]
        evidence[rule_id] = {
            "matched": bool(matches) if hosts else None, "count": len(matches),
            "first_utc": min(stamps).isoformat() if stamps else None, "last_utc": max(stamps).isoformat() if stamps else None,
            "basis": "同主机保存记录，独立于定级", "samples": [hit.row.proof() for hit in matches[:3]],
        }
    return evidence


def _tx_hang_occurrences(candidate):
    proof = candidate.metrics.get("host_rule_hit", {}).get("KB-NET-008")
    if candidate.rule.id != "KB-NET-012" or not proof or not proof["first_utc"]:
        return []
    return [DeepRelatedOccurrence(
        title="网卡发送卡死并被驱动重置", host_name=candidate.hits[0].row.host.display_ref,
        count=proof["count"], first_utc=proof["first_utc"], last_utc=proof["last_utc"],
    )]


def _finding_occurrences(candidate: Candidate) -> list[DeepOccurrence]:
    groups = defaultdict(list)
    for hit in _occurrence_hits(candidate.rule, candidate.hits):
        host = hit.row.host
        name = hit.name if candidate.rule.evaluator == "config_match" else candidate.target.display_ref
        groups[(host.stable_id if host else "", name)].append(hit)
    occurrences = []
    for (_, name), hits in groups.items():
        stamps = [hit.row.stamp for hit in hits if hit.row.stamp]
        values = [hit.value for hit in hits if hit.value is not None]
        versions = {key: str(hits[0].facts[key]) for key in ("driver", "driver_version", "firmware_version") if hits[0].facts.get(key)}
        detail = f"任意 24 小时内最多 {candidate.metrics['count_24h_max']:,} 次" if candidate.rule.id == "KB-STO-001" else ""
        occurrences.append(DeepOccurrence(
            entity=candidate.target, host=hits[0].row.host, object_name=name,
            first_utc=min(stamps).isoformat() if stamps else None, last_utc=max(stamps).isoformat() if stamps else None,
            count=len(hits) if candidate.rule.evaluator not in {"config_match", "health_status"} else None,
            count_window=window_counts(stamps, instant(candidate.metrics["count_window"]["end"])) if candidate.metrics.get("count_window") else {},
            peak=max(values, default=None), unit=candidate.rule.value_unit, versions=versions,
            recovery_note=recovery_note(candidate.presence), detail=detail,
        ))
    return occurrences


def _finding(dataset, candidate: Candidate):
    rule, target, hits = candidate.rule, candidate.target, candidate.hits
    identifier = f"knowledge.{rule.id.removeprefix('KB-').lower()}"
    category = DeepCategory.CURRENT_RISK if rule.evaluator in {"config_match", "health_status"} else DeepCategory.HISTORICAL_HEALTH
    hosts = {hit.row.host.stable_id: hit.row.host for hit in hits if hit.row.host}
    entities = list({item.stable_id: item for item in (target, *hosts.values())}.values())
    scope_id = "|".join(candidate.scope)
    scope = FindingScope(scope_type=ScopeType.ENTITY, scope_id=scope_id, dimension_key=identifier)
    evidence = []
    used = set()
    for hit in hits:
        row = hit.row
        location = (row.pointer, row.line_number)
        if not row.pointer or location in used or len(evidence) >= 5:
            continue
        used.add(location)
        stamp = row.stamp.isoformat() if row.stamp else dataset.manifest.created_at_utc
        key = hashlib.sha256(f"{row.pointer}|{row.line_number}".encode()).hexdigest()[:16]
        evidence.append(EvidenceReference(
            ref=f"knowledge-evidence:{key}", kind="event" if row.source == "event" else row.record.kind if row.record else "log",
            dataset_id=dataset.dataset_id, source=row.record.source if row.record else DeepSource(api="EventManager"),
            entity=row.host or target, window=DeepWindow(start=stamp, end=stamp, sample_count=1),
            raw_pointer=row.pointer, value_summary={"source_line_number": row.line_number} if row.line_number is not None else {},
        ))
    subject = target.display_ref or "对应对象"
    if target.type == "Object" and len(hosts) == 1:
        host = next(iter(hosts.values())).display_ref
        subject = f"{host} 的 {subject}" if host else subject
    if rule.evaluator == "config_match":
        version = hits[0].facts.get("driver_version")
        driver = hits[0].facts.get("driver") or "资料不足"
        firmware = hits[0].facts.get("firmware_version")
        fact = f"采集时 {subject} 的驱动为 {driver}" + (f"，版本 {version}" if version else "")
        fact += (f"，固件版本 {firmware}" if firmware else "") + "。"
    elif category == DeepCategory.HISTORICAL_HEALTH:
        count = candidate.metrics["count"] or len(hits)
        fact = f"{subject} 在最近30天取得 {count} 条相关记录。"
        if candidate.metrics.get("timed_out"):
            fact += f"在 {subject} 记录到超时。"
        if len(hosts) > 1:
            count = Counter(hit.row.host.display_ref for hit in hits if hit.row.host)
            fact += "涉及" + "、".join(f"{name} {amount} 条" for name, amount in sorted(count.items())) + "。"
    else:
        fact = rule.meaning.rstrip("。") + "。"
    if evidence and rule.id in {"KB-STO-001", "KB-STO-002"}:
        peak = candidate.metrics["max"]
        evidence[0].value_summary["storage_latency"] = {
            "asset": target.display_ref, "target_id": target.stable_id,
            "count": candidate.metrics["count"], "peak_ms": peak / 1000 if peak is not None and rule.value_unit == "us" else peak,
            "hosts": dict(Counter(hit.row.host.display_ref for hit in hits if hit.row.host)),
        }
    occurrences = _finding_occurrences(candidate)
    stamps = [hit.row.stamp for hit in _occurrence_hits(rule, hits) if hit.row.stamp]
    if candidate.priority is None:
        fact = rule.meaning
    finding = DeepFinding(
        finding_id=finding_id(identifier, scope), rule_id=identifier, rule_version="kb-v0", title=rule.title,
        category=category, confidence_class=ConfidenceClass.FACT, scope=scope, display_priority=candidate.priority,
        fact=fact, finding=fact, meaning=rule.meaning, entities=entities, evidence=evidence, verification_guidance=rule.advice,
        still_present=candidate.presence.present if candidate.presence else True,
        presence_method=candidate.presence.method if candidate.presence else "",
        first_occurred_utc=min(stamps).isoformat() if stamps else None,
        last_occurred_utc=max(stamps).isoformat() if stamps else None,
        occurrences=occurrences,
        related_occurrences=_tx_hang_occurrences(candidate),
    )
    return finding


def evaluate_knowledge(dataset, event_samples, pack: KnowledgePack | None = None) -> KnowledgeAnalysis:
    pack = pack if pack is not None else load_knowledge_pack()
    inventory = InventoryFacts(dataset)
    logs = [record for record in dataset.records if record.kind == "log"]
    observations = [event_observation(item, inventory) for item in event_samples]
    observations.extend(log_observations(logs))
    context = ObservationContext(dataset, pack, inventory, observations)
    context.uplinks = UplinkHistory(inventory, observations, context.grading_window)
    by_source = defaultdict(list)
    for row in observations:
        by_source[row.source].append(row)
    result = KnowledgeAnalysis()
    rows = {}
    insufficient = {}
    grouped_inputs = []
    reboot_hits = []
    referenced = {name for rule in pack.rules for condition in [*rule.exclusions, *(item[1] for item in rule.levels)]
                  for name in condition.host_rules}
    exclusions = Counter()
    outside = HistoricalExclusions()
    raw_matches = set()
    blocked = {}
    for row in observations:
        if reason := context.excluded(row):
            blocked[id(row)] = reason
            exclusions[reason] += 1
            if row.source == "event":
                result.excluded_events.add(row.identity)
            elif row.source.startswith("log:"):
                result.excluded_logs.add(row.identity)
    for rule in pack.rules:
        if set(rule.sources) <= {"nsx_alarm", "avi_event"}:
            rows[rule.id] = {
                "status": "catalog_only", "sources": list(rule.sources), "kb": list(rule.kb), "alarm_names": list(rule.alarm_names),
                "reason": "avi_event_id_not_collected" if "avi_event" in rule.sources else "product_collection_deferred",
            }
            continue
        state = {"status": "no_match", "groups": [], "sources": list(rule.sources), "kb": list(rule.kb)}
        rows[rule.id] = state
        incomplete_objects = set()
        incomplete = False
        missing_scope = 0
        if rule.evaluator == "config_match":
            hits, incomplete_objects, incomplete, missing_scope = _config_hits(rule, inventory)
        elif rule.evaluator == "health_status":
            hits, incomplete_objects, incomplete, applicable = _health_hits(rule, dataset)
            if not applicable:
                state["status"] = "not_applicable"
                continue
        else:
            hits = []
            identifiers = _identifiers(rule)
            for source in rule.observation_sources:
                for row in by_source[source]:
                    hit = _match(rule, row, identifiers)
                    if hit is None:
                        continue
                    if rule.id == "KB-NET-008":
                        name, basis = inventory.nic_name(row.host, row.text)
                        hit = Hit(row, name, hit.value, {"nic_grouping": basis})
                    raw_matches.add(id(row))
                    if "-DEEP-" in rule.overlap or "-LOG-" in rule.overlap:
                        claims = result.event_claims if row.source == "event" else result.log_claims
                        claims[rule.overlap].add(row.identity)
                    if id(row) in blocked:
                        if blocked[id(row)] == "host_reboot" and not grading_exclusion(row.stamp, context.grading_window):
                            reboot_hits.append((rule, hit))
                        continue
                    reason = grading_exclusion(row.stamp, context.grading_window)
                    retain_older = rule.id == "KB-HOST-008" or rule.params.get("retain_older")
                    if reason and not (retain_older and reason == "older_record"):
                        outside.add(rule.id, reason, row.stamp, row.pointer, hit.name or None)
                        if reason == "unknown_time":
                            incomplete = True
                            if scope := _scope(rule, hit, inventory):
                                incomplete_objects.add(scope[0])
                        continue
                    hits.append(hit)
        groups = defaultdict(list)
        targets = {}
        for hit in hits:
            match_scope = _scope(rule, hit, inventory)
            if match_scope is None:
                missing_scope += 1
                if hit.row.target_entity and rule.group_by not in {"host", "cluster"}:
                    incomplete_objects.add(("", hit.row.target_entity.stable_id))
                continue
            key, target = match_scope
            targets[key] = target
            groups[key].append(hit)
        if missing_scope:
            state["unresolved_scope_input_count"] = missing_scope
        insufficient[rule.id] = incomplete_objects
        for key, group in groups.items():
            grouped_inputs.append((rule, key, targets[key], group))
            if rule.id in referenced:
                for hit in group:
                    if hit.row.host:
                        context.host_matches[rule.id, hit.row.host.stable_id].append(hit)
        log_sources = {source for source in rule.sources if source.startswith("log:")}
        replay_limited = [
            source for source in sorted(log_sources) if not any(
                (f"log:{log_category(record.selector.get('category'))}" == source or
                 source == "log:vmkernel" and log_category(record.selector.get("category")) == "vmkwarning")
                and record.metadata.get("kb_pack_fingerprint") == pack.fingerprint
                and record.metadata.get("read_complete")
                for record in logs
            )
        ]
        if replay_limited:
            state["limited_log_sources"] = replay_limited
        history = context.event_history
        filtered = {event_id(name) for name in history.get("event_type_filter", [])}
        event_limited = "event" in rule.sources and bool(
            context.event_scope_partial
            or (filtered and not _identifiers(rule) <= filtered)
        )
        if event_limited:
            state["event_scope_limited"] = True
        if rule.evaluator not in {"config_match", "health_status"}:
            recorded_sources = {f"log:{log_category(record.selector.get('category'))}" for record in logs}
            if "log:vmkwarning" in recorded_sources:
                recorded_sources.add("log:vmkernel")
            if by_source["event"] or history.get("pagination_complete"):
                recorded_sources.add("event")
            missing_sources = [source for source in rule.sources if source not in recorded_sources]
            if missing_sources:
                state["missing_sources"] = missing_sources
            if not hits and len(missing_sources) == len(rule.sources):
                state["status"] = "source_unavailable"
                continue
        if incomplete or incomplete_objects or missing_scope or (not hits and (replay_limited or event_limited)):
            state["status"] = "insufficient_data"

    anchors = [(rule.id, hit.row) for rule, _, _, hits in grouped_inputs if rule.id in ANCHOR_RULES for hit in _deduplicate(hits)]
    incidents = HostIncidents(context, anchors)
    candidates = []
    for rule, key, target, hits in grouped_inputs:
        remaining, merged = [], []
        for hit in hits:
            if incident := incidents.associate(rule.id, hit.row, hit.name or hit.row.name):
                merged.append(incident.label)
            else:
                remaining.append(hit)
        if merged:
            original = _candidate(rule, key, target, hits, context, inventory)
            details = {
                "rule_id": rule.id, "object_id": target.stable_id, "object": target.display_ref, "scope": key,
                "status": "merged_host_incident", "original_status": original.reason, "original_priority": original.priority,
                "metrics": original.metrics, "presence": original.presence.diagnostic(), "match_count": len(hits),
                "merged_count": len(merged), "merged_into": list(dict.fromkeys(merged)),
                "samples": [hit.row.proof() for hit in hits[:3]],
            }
            incidents.groups.append(details)
            rows[rule.id]["groups"].append(details)
            rows[rule.id]["status"] = "observed"
        if remaining:
            candidates.append(_candidate(rule, key, target, remaining, context, inventory))
    for rule, hit in reboot_hits:
        incidents.associate(rule.id, hit.row, hit.name or hit.row.name)
    incidents.claim_legacy(observations, event_samples, result.event_claims, result.log_claims, context.grading_window, blocked)
    by_rule_id = {rule.id: rule for rule in pack.rules}
    superseded = {}
    superseded_hosts = defaultdict(set)
    for item in candidates:
        if item.priority:
            for name in item.rule.supersedes:
                if name in by_rule_id and by_rule_id[name].group_by != item.rule.group_by:
                    superseded_hosts[name].update(hit.row.host.stable_id for hit in item.hits if hit.row.host)
                else:
                    superseded[name, item.scope] = item.rule.id
    for item in candidates:
        state = rows[item.rule.id]
        reason = item.reason
        hosts = {hit.row.host.stable_id for hit in item.hits if hit.row.host}
        if (item.rule.id, item.scope) in superseded or (hosts and hosts <= superseded_hosts.get(item.rule.id, set())):
            reason = "superseded"
        elif item.priority and item.rule.overlap and "-DEEP-" not in item.rule.overlap and "-LOG-" not in item.rule.overlap:
            reason = "standard_overlap"
        elif reason == "matched" and item.presence.present is not True:
            reason = "recovered" if item.presence.present is False else "insufficient_context"
        details = {
            "object": item.target.display_ref, "object_id": item.target.stable_id, "status": reason,
            "scope": list(item.scope), "hosts": sorted({hit.row.host.display_ref for hit in item.hits if hit.row.host}),
            "priority": item.priority if reason not in {"recovered", "insufficient_context"} else None,
            "metrics": item.metrics, "match_count": len(item.hits),
            "samples": [hit.row.proof() for hit in item.hits[:3]],
            "meaning": item.rule.meaning,
            "presence": item.presence.diagnostic(),
        }
        if item.rule.overlap:
            details["overlap"] = item.rule.overlap
        if reason == "standard_overlap":
            details["advice"] = item.rule.advice
        state["groups"].append(details)
        if reason == "matched":
            result.findings.append(_finding(dataset, item))
        elif reason == "recovered":
            result.historical_attention.append(_finding(dataset, Candidate(
                item.rule, item.scope, item.target, item.hits, None, reason, item.metrics, item.presence,
            )))
        elif reason == "below_threshold" and item.hits and item.rule.params.get("retain_below_threshold"):
            presence = Presence(False, "driver_low_count", item.presence.first, item.presence.last)
            historical = _finding(dataset, Candidate(item.rule, item.scope, item.target, item.hits, None, reason, item.metrics, presence))
            historical.history_state = "历史日志记录"
            for occurrence in historical.occurrences:
                occurrence.recovery_note = "已取得的报错次数未达到定级条件"
            result.historical_attention.append(historical)
        if reason == "insufficient_context":
            insufficient[item.rule.id].add(item.scope)
        elif item.hits:
            state["status"] = "observed"
            insufficient[item.rule.id].discard(item.scope)

    for rule_id, objects in insufficient.items():
        state = rows[rule_id]
        state["insufficient_object_count"] = len(objects)
        if objects and state["status"] == "no_match":
            state["status"] = "insufficient_data"

    by_rule = defaultdict(list)
    for finding in [*result.findings, *result.historical_attention]:
        identifier = f"KB-{finding.rule_id.removeprefix('knowledge.').upper()}"
        if identifier in ANCHOR_RULES:
            host = next((entity.stable_id for entity in finding.entities if entity.type.removeprefix("vim.") == "HostSystem"), "")
            finding.related_occurrences.extend(incidents.observations_for(identifier, host))
        by_rule[finding.rule_id].append(finding)
    if incidents.items:
        result.incident_diagnostics = incidents.diagnostic()
    for identifier, findings in by_rule.items():
        evidence = {ref.ref: ref for item in findings for ref in item.evidence}
        result.results.append(DeepRuleResult(
            rule_id=identifier, rule_version=findings[0].rule_version, category=findings[0].category, profile="knowledge",
            status=DeepResultStatus.FINDING, finding_ids=[item.finding_id for item in findings],
            evidence_refs=list(evidence), derived_evidence=list(evidence.values()), evaluated_at_utc=now_utc_iso(),
        ))
    unknown = _index_candidates(observations, raw_matches, context, pack)
    result.diagnostics = {
        "action": "analysis.knowledge_rules", "status": "partial" if pack.errors else "ok",
        "pack_fingerprint": pack.fingerprint, "loaded_count": len(pack.rules), "errors": pack.errors,
        "rules": rows, "excluded_counts": dict(exclusions), "unconfirmed": unknown,
        "historical_window": outside.diagnostic("analysis.knowledge_history_window", context.grading_window),
    }
    return result


def _index_candidates(observations, matched, context, pack):
    groups = {}
    previous = {}
    for row in sorted(observations, key=lambda item: item.stamp or MIN_TIME):
        if id(row) in matched or context.excluded(row):
            continue
        hit = pack.index.events.get(event_id(row.identifier))
        options = [hit] if hit else list(pack.index.log_hits(row.text)) if row.source.startswith("log:") else []
        for candidate in options:
            host = row.host.stable_id if row.host else "environment"
            key = host, event_alias(row.identifier) if hit else candidate["feature"]
            if row.stamp and row.identifier and key in previous and (row.stamp - previous[key]).total_seconds() <= 5:
                continue
            if row.stamp:
                previous[key] = row.stamp
            item = groups.setdefault(key, {
                **candidate, "host": row.host.display_ref if row.host else None,
                "sample": row.proof(), "count": 0, "first_seen": None, "last_seen": None,
            })
            item["count"] += 1
            if row.stamp:
                item["first_seen"] = item["first_seen"] or row.stamp.isoformat()
                item["last_seen"] = row.stamp.isoformat()
    return list(groups.values())
