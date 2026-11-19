"""Canonical host identities shared by collection, replay and evidence matching."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from vstacklens.deep.contracts import DeepDataset


def canonical_type(value: str) -> str:
    return str(value).rsplit(".", 1)[-1]


def _rewrite(value: Any, aliases: dict[str, str], key: str = "") -> Any:
    if key in {"raw_pointer", "input_pointer", "input_pointers", "ref", "evidence_refs", "original_entity"}:
        return value
    if isinstance(value, dict):
        return {name: _rewrite(item, aliases, name) for name, item in value.items()}
    if isinstance(value, list):
        return [_rewrite(item, aliases, key.rstrip("s")) for item in value]
    if isinstance(value, str):
        if key in {"type", "entity_type"} and canonical_type(value) == "HostSystem":
            return "HostSystem"
        if key in {"id", "stable_id", "host_id", "entity_id", "entity", "matched_object_id", "scope_id", "member_id"}:
            return aliases.get(value, value)
    return value


def normalize_host_entities(dataset: DeepDataset) -> DeepDataset:
    groups = defaultdict(list)
    references = defaultdict(list)
    for record in dataset.records:
        entity = record.entity
        if canonical_type(entity.type) != "HostSystem":
            continue
        name = entity.display_ref.strip().rstrip(".").casefold()
        moref = record.metadata.get("moref") or record.metadata.get("moid")
        groups[name or entity.stable_id].append(record)
        if moref:
            references[str(moref)].append(record)
    aliases = dict(dataset.manifest.entity_aliases)
    for records in [*groups.values(), *references.values()]:
        members = [record.entity for record in records]
        morefs = {str(record.metadata.get("moref") or record.metadata.get("moid")) for record in records
                  if record.metadata.get("moref") or record.metadata.get("moid")}
        explicit = {item.stable_id for item in members if not item.stable_id.startswith("derived:")}
        if len(explicit) > 1 or len(morefs) > 1:
            # Equal display names alone cannot merge conflicting real UUIDs.
            continue
        preferred = min(members, key=lambda item: (
            item.stable_id.startswith("derived:"), item.type != "HostSystem", item.stable_id,
        ))
        for entity in members:
            if entity.stable_id != preferred.stable_id:
                aliases[entity.stable_id] = preferred.stable_id
    for original in list(aliases):
        destination = aliases[original]
        visited = {original}
        while destination in aliases and destination not in visited:
            visited.add(destination)
            destination = aliases[destination]
        aliases[original] = destination
    changed = bool(aliases) or any(
        record.entity.type != "HostSystem" and canonical_type(record.entity.type) == "HostSystem"
        for record in dataset.records
    )
    if not changed:
        return dataset
    copy = dataset.model_copy(deep=True)
    for record in copy.records:
        entity = record.entity
        if canonical_type(entity.type) == "HostSystem":
            record.metadata.setdefault("original_entity", entity.model_dump())
            entity.type = "HostSystem"
            entity.stable_id = aliases.get(entity.stable_id, entity.stable_id)
        record.metadata = _rewrite(record.metadata, aliases)
        record.value = _rewrite(record.value, aliases)
        record.selector = _rewrite(record.selector, aliases)
    copy.raw_events = _rewrite(copy.raw_events, aliases)
    copy.event_analysis_inputs = _rewrite(copy.event_analysis_inputs, aliases)
    copy.manifest.entity_aliases = aliases
    return copy
