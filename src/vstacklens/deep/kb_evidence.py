"""Adapt available Deep event and log evidence to the knowledge rule vocabulary."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from vstacklens.deep.collection_window import collection_window, grading_exclusion, grading_window, instant
from vstacklens.deep.contracts import DatasetRecord, DeepEntity
from vstacklens.deep.event_collection import event_analysis_incomplete, event_time
from vstacklens.deep.event_rules import event_message
from vstacklens.deep.kb_inventory import InventoryFacts
from vstacklens.deep.kb_rules import KnowledgePack, event_alias, event_id, log_category, vob_ids
from vstacklens.deep.logs import parse_log_line_timestamp


SELF_NOISE = re.compile(r"\bVStackLens(?:[.\s/_-]|$)|\bvstacklens\.deep\b", re.I)
VMNIC = re.compile(r"\bvmnic\d+\b", re.I)
VMK = re.compile(r"\bvmk\d+\b", re.I)
DEVICE = re.compile(r"\b(?:naa|eui|t10)\.[A-Za-z0-9_:.+-]+", re.I)
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4,8}-[0-9a-f-]{4,24}\b", re.I)
VOLUME = re.compile(r'\b(?:NFS(?:\d+)? volume|VMFS volume|datastore)\s+(?:"([^"]+)"|\'([^\']+)\'|([^\s,;]+))', re.I)
LINK_PATH = re.compile(
    r"(?:linkstate|net\.(?:lacp|connectivity|dvport)|storage\.(?:apd|redundancy|connectivity)|"
    r"vmfs\.(?:heartbeat|nfs\.server)|\b(?:link (?:is )?(?:down|up)|all paths down)\b)", re.I,
)


@dataclass(slots=True)
class Observation:
    source: str
    stamp: datetime | None
    text: str
    host: DeepEntity | None = None
    cluster: DeepEntity | None = None
    target_entity: DeepEntity | None = None
    name: str = ""
    identifier: str = ""
    pointer: str = ""
    line_number: int | None = None
    record: DatasetRecord | None = None
    identity: Any = None
    host_references: tuple[DeepEntity, ...] = ()

    def proof(self) -> dict:
        return {
            "source": self.source, "event_id": self.identifier or None, "feature": self.text[:1000],
            "timestamp": self.stamp.isoformat() if self.stamp else None,
            "host": self.host.display_ref if self.host else None,
            "input_pointer": self.pointer or None, "source_line_number": self.line_number,
        }


def log_identity(record, row):
    stamp = row.get("timestamp") or instant(row.get("timestamp_utc"))
    content = row.get("content_hash") or hashlib.sha256(str(row.get("line", "")).rstrip("\r\n").encode()).hexdigest()
    if stamp is not None:
        return record.entity.stable_id, stamp, content
    return record.entity.stable_id, record.record_id, row.get("source_line_number"), content


def log_text_rows(record):
    from vstacklens.deep.log_signals import source_line_number

    seen = set()
    for key in ("kb_log_rows", "analysis_rows"):
        for row in record.metadata.get(key) or []:
            if not row.get("line"):
                continue
            identity = log_identity(record, row)
            if identity not in seen:
                seen.add(identity)
                yield row
    if not isinstance(record.value, dict):
        return
    by_number = {
        row.get("source_line_number") for key in ("kb_log_rows", "analysis_rows")
        for row in record.metadata.get(key) or [] if row.get("line") and row.get("source_line_number") is not None
    }
    for index, line in enumerate(record.value.get("lines") or []):
        number = source_line_number(record, index)
        if number is not None and number in by_number:
            continue
        row = {"line": str(line), "source_line_number": number, "timestamp": parse_log_line_timestamp(str(line))}
        identity = log_identity(record, row)
        if identity not in seen:
            seen.add(identity)
            yield row


def _event_objects(sample):
    result = defaultdict(list)
    for item in sample.get("resolved_entities", ()):
        try:
            obj = DeepEntity.model_validate(item)
        except (ValueError, TypeError):
            continue
        result[obj.type.removeprefix("vim.")].append(obj)
    return result


def event_observation(sample, inventory: InventoryFacts) -> Observation:
    refs = _event_objects(sample)
    hosts = refs.get("HostSystem", [])
    clusters = refs.get("ClusterComputeResource", []) or refs.get("ComputeResource", [])
    preferred = refs.get("Datastore", []) or refs.get("VirtualMachine", []) or refs.get("Network", [])
    reported = inventory.host(sample.get("host"))
    host = hosts[0] if len(hosts) == 1 else reported
    if len(hosts) > 1 and host and all(item.stable_id != host.stable_id for item in hosts):
        host = None
    if host:
        host = inventory.host(host.stable_id) or host
    target = preferred[0] if len(preferred) == 1 else None
    return Observation(
        source="event", stamp=event_time(sample), text=event_message(sample), host=host,
        cluster=clusters[0] if len(clusters) == 1 else None, target_entity=target,
        name=target.display_ref if target else "",
        identifier=str(sample.get("event_type_id") or sample.get("event_type") or sample.get("eventTypeId") or ""),
        pointer=next(iter(sample.get("input_pointers", [])), ""), identity=id(sample),
        host_references=tuple(hosts),
    )


def log_observations(records):
    for record in records:
        category = log_category(record.selector.get("category") or record.metadata.get("log_category"))
        source = f"log:{category}"
        for row in log_text_rows(record):
            text = str(row["line"])
            stamp = row.get("timestamp") or instant(row.get("timestamp_utc")) or parse_log_line_timestamp(text)
            # VOB names are structured tokens, not a substring guess from a fault sentence.
            ids = vob_ids(text) if category in {"vobd", "fdm"} else ()
            for name in ids or ("",):
                yield Observation(
                    source=source, stamp=stamp, text=text, host=record.entity, identifier=name,
                    pointer=record.raw_pointer, line_number=row.get("source_line_number"), record=record,
                    identity=log_identity(record, row),
                )


def target_name(row: Observation, grouping: str, captured: str = "") -> str:
    if captured:
        return captured.strip().strip("'\",;.")
    if grouping.endswith("+vmnic"):
        pattern = VMNIC
    elif grouping.endswith("+vmk"):
        pattern = VMK
    elif grouping.endswith("+device"):
        match = DEVICE.search(row.text) or UUID.search(row.text)
        return match[0].rstrip(".,:") if match else ""
    elif grouping.endswith("+datastore"):
        if row.target_entity and row.target_entity.type.removeprefix("vim.") == "Datastore":
            return row.target_entity.display_ref or row.target_entity.stable_id
        match = VOLUME.search(row.text)
        return next((item for item in match.groups() if item), "").rstrip(".,:") if match else ""
    else:
        return row.name
    match = pattern.search(row.text)
    return match[0] if match else ""


def event_target(row: Observation) -> str:
    for pattern in (VMNIC, VMK, DEVICE):
        if match := pattern.search(row.text):
            return match[0].rstrip(".,:").casefold()
    return target_name(row, "host+datastore").casefold() or row.name.casefold()


class ObservationContext:
    def __init__(self, dataset, pack: KnowledgePack, inventory: InventoryFacts, observations: list[Observation]) -> None:
        self.inventory = inventory
        self.start, self.end = collection_window(dataset)
        self.grading_window = grading_window(dataset)
        self.by_group = defaultdict(list)
        self.host_matches = defaultdict(list)
        self.maintenance = defaultdict(list)
        self.event_history = next((item for item in reversed(dataset.collection_log) if item["action"] == "event.history"), {})
        self.event_scope_partial = event_analysis_incomplete(dataset, self.event_history)
        starts = {}
        for row in sorted((item for item in observations if item.host and item.stamp and item.identifier), key=lambda item: item.stamp):
            host = row.host.stable_id
            identifier = event_id(row.identifier)
            if identifier == "enteredmaintenancemodeevent":
                starts.setdefault(host, row.stamp)
            elif identifier == "exitmaintenancemodeevent" and host in starts:
                self.maintenance[host].append((starts.pop(host), row.stamp))
            for group, members in pack.groups.items():
                if any(event_alias(member.identifier) == event_alias(identifier) and
                       (member.message is None or member.message.search(row.text)) for member in members):
                    self.by_group[(group, host)].append((row.stamp, event_target(row)))
        for host, stamp in starts.items():
            if self.end and self.end >= stamp:
                self.maintenance[host].append((stamp, self.end))

    def near(self, group: str, row: Observation, target: str, minutes: float, *, include_older=False) -> bool | None:
        if row.host is None or row.stamp is None:
            return None
        host = row.host.stable_id
        delta = timedelta(minutes=minutes)
        if group == "host_reboot" and (boot := self.inventory.boots.get(host)):
            if (include_older or not grading_exclusion(boot, self.grading_window)) and abs(boot - row.stamp) <= delta:
                return True
        targets = self.by_group.get((group, host), ())
        allow_host = group in {"host_reboot", "host_disconnected", "host_user_disconnect"}
        for stamp, object_name in targets:
            if not include_older and grading_exclusion(stamp, self.grading_window):
                continue
            if abs(stamp - row.stamp) <= delta and (allow_host or not target or object_name == target.casefold()):
                return True
        return False

    def maintenance_at(self, row: Observation) -> bool:
        return bool(row.host and row.stamp and any(
            start <= row.stamp <= end for start, end in self.maintenance.get(row.host.stable_id, ())
        ))

    def excluded(self, row: Observation) -> str | None:
        if row.source.startswith("log:") and row.stamp and self.start and self.end and self.start <= row.stamp <= self.end and SELF_NOISE.search(row.text):
            return "collector_activity"
        if LINK_PATH.search(f"{row.identifier} {row.text}"):
            if self.maintenance_at(row):
                return "host_maintenance"
            if self.near("host_reboot", row, "", 10, include_older=True):
                return "host_reboot"
        return None
