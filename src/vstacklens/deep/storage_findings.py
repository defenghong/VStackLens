"""Present each storage latency problem once for a verified storage identity."""
from __future__ import annotations

from collections import Counter, defaultdict

from vstacklens.deep.collection_window import instant
from vstacklens.deep.contracts import DeepEntity, FindingScope, ScopeType, finding_id
from vstacklens.deep.kb_inventory import InventoryFacts


LATENCY_RULES = {"STO-LOG-001", "knowledge.sto-001", "knowledge.sto-002"}
PRIORITY = {"P1": 0, "P2": 1, "P3": 2}


def _latency_values(finding):
    if not finding.evidence:
        return None
    summary = finding.evidence[0].value_summary
    latency = summary.get("storage_latency")
    if isinstance(latency, dict):
        return latency if latency.get("asset") and isinstance(latency.get("count"), int) else None
    value = summary.get("value") or {}
    if not isinstance(value, dict) or not value.get("storage_or_device") or not isinstance(value.get("count"), int):
        return None
    return {
        "asset": value["storage_or_device"], "count": value["count"], "peak_ms": value.get("peak_latency_ms"),
        "hosts": {finding.evidence[0].entity.display_ref: value["count"]},
    }


def _target(inventory, finding, values):
    if values.get("target_id"):
        existing = next((
            entity for entity in finding.entities
            if entity.stable_id == values["target_id"] and entity.type in {"Datastore", "StorageDevice"}
        ), None)
        if existing is not None:
            return existing
    asset = str(values["asset"])
    if datastore := inventory.datastore(asset):
        return datastore
    if asset.casefold().startswith(("naa.", "eui.", "t10.")):
        return DeepEntity(type="StorageDevice", stable_id=f"device:{asset.casefold()}", display_ref=asset)
    return None


def merge_storage_latency_findings(dataset, findings, results):
    inventory = None
    groups = defaultdict(list)
    others = []
    replacements = {}
    for finding in findings:
        if finding.rule_id not in LATENCY_RULES or not (values := _latency_values(finding)):
            others.append(finding)
            continue
        if inventory is None:
            inventory = InventoryFacts(dataset)
        target = _target(inventory, finding, values)
        if target is None:
            others.append(finding)
            continue
        hosts = {row.host.stable_id for row in finding.occurrences if row.host}
        if not hosts:
            hosts = {ref.entity.stable_id for ref in finding.evidence if ref.entity.type == "HostSystem"}
        if len(hosts) != 1:
            others.append(finding)
            continue
        groups[target.stable_id, next(iter(hosts)), finding.display_priority].append((finding, target, values))
    for (_, host_id, priority), entries in groups.items():
        findings_for_asset = [finding for finding, _, _ in entries]
        preferred = min(findings_for_asset, key=lambda item: (item.rule_id == "STO-LOG-001", PRIORITY[item.display_priority]))
        merged = preferred.model_copy()
        target = entries[0][1]
        merged.display_priority = priority
        merged.scope = FindingScope(scope_type=ScopeType.ENTITY, scope_id=f"{host_id}|{target.stable_id}", dimension_key="storage_latency_deterioration")
        merged.finding_id = finding_id(merged.rule_id, merged.scope)
        entities = {target.stable_id: target}
        counts = Counter()
        for item, _, values in entries:
            entities.update({entity.stable_id: entity for entity in item.entities})
            counts.update({name: count for name, count in (values.get("hosts") or {}).items() if name})
            replacements[item.finding_id] = merged.finding_id
        merged.entities = list(entities.values())
        merged.evidence = [ref for item in findings_for_asset for ref in item.evidence]
        merged.occurrences = [
            row.model_copy(update={
                "entity": target, "object_name": target.display_ref,
                "host": row.host or (row.entity if row.entity.type == "HostSystem" else None),
            }) for item in findings_for_asset for row in item.occurrences
        ]
        first = [stamp for item in findings_for_asset if (stamp := instant(item.first_occurred_utc)) is not None]
        last = [stamp for item in findings_for_asset if (stamp := instant(item.last_occurred_utc)) is not None]
        merged.first_occurred_utc = min(first).isoformat() if first else None
        merged.last_occurred_utc = max(last).isoformat() if last else None
        count = sum(values["count"] for _, _, values in entries)
        peaks = [values["peak_ms"] for _, _, values in entries if values.get("peak_ms") is not None]
        merged.fact = f"{target.display_ref} 在最近30天的日志中记录到 {count} 次延迟恶化"
        if peaks:
            merged.fact += f"，最高 {max(peaks):g} 毫秒"
        merged.fact += "。"
        if counts:
            merged.fact += "涉及" + "、".join(f"{name} {amount} 次" for name, amount in sorted(counts.items())) + "。"
        merged.finding = merged.fact
        if merged.rule_id == "STO-LOG-001":
            merged.verification_guidance = f"按涉及主机核对{target.display_ref}的同时间段日志、实际延迟和链路状态，再查存储侧对应记录。"
        others.append(merged)
    for result in results:
        result.finding_ids = list(dict.fromkeys(replacements.get(identifier, identifier) for identifier in result.finding_ids))
    return others
