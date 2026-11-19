"""Read-only browsing groups. Execution and credentials keep their real archive IDs."""
from __future__ import annotations

from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from vstacklens.application.connection_probe import normalize_vcenter_address
from vstacklens.application.report_names import archive_address, environment_display_name
from vstacklens.reports.history_compare import INSTANCE_UUID_PATTERN


@dataclass(frozen=True, slots=True)
class EnvironmentGroup:
    db_path: Path
    key: str
    representative_id: str
    member_ids: tuple[str, ...]
    run_ids: tuple[str, ...]
    display_name: str
    instance_uuid: str | None
    first_time: str
    last_time: str
    _allowed: frozenset[str] = field(init=False, compare=False, repr=False)

    def __post_init__(self):
        object.__setattr__(self, "_allowed", frozenset(self.run_ids))

    def contains(self, run_id):
        return run_id in self._allowed

    def sql_filter(self, column):
        if not re.fullmatch(r"(?:[A-Za-z_][A-Za-z_0-9]*\.)?run_id", column):
            raise ValueError("Unexpected task identifier column")
        if not self.run_ids:
            return "0", ()
        if len(self.run_ids) > 500:
            return f"{column} IN (SELECT value FROM json_each(?))", (json.dumps(self.run_ids),)
        marks = ",".join("?" for _ in self.run_ids)
        return f"{column} IN ({marks})", self.run_ids


def _stamp(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).timestamp()
    except (TypeError, ValueError, OverflowError):
        return float("-inf")


def _endpoint_groups(db_path, endpoint, archives, tasks, instances):
    observed = set().union(*(instances[task["run_id"]] for task in tasks))
    archive_instances = defaultdict(set)
    by_id = {row["vcenter_id"]: row for row in archives}
    for task in tasks:
        archive_instances[task["vcenter_id"]].update(instances[task["run_id"]])
    single = next(iter(observed)) if len(observed) == 1 else None
    buckets = defaultdict(list)
    members = defaultdict(set)
    for task in tasks:
        owner = task["vcenter_id"]
        task_instances = instances[task["run_id"]]
        if len(observed) <= 1:
            partition = single or "address"
        elif len(task_instances) == 1:
            partition = next(iter(task_instances))
        elif not task_instances and len(archive_instances[owner]) == 1:
            partition = next(iter(archive_instances[owner]))
        else:
            # Never assign an ambiguous task to two different vCenters.
            partition = "unverified-" + (task["run_id"] if task_instances else owner)
        buckets[partition].append(task)
        members[partition].add(owner)
    assigned = set().union(*members.values()) if members else set()
    for owner in by_id.keys() - assigned:
        partition = (single or "address") if len(observed) <= 1 else "unverified-" + owner
        members[partition].add(owner)
    groups = []
    for partition, owners in members.items():
        records = sorted(
            buckets[partition], key=lambda row: (_stamp(row["stamp"]), row["run_id"]), reverse=True
        )
        if records:
            chosen = by_id[records[0]["vcenter_id"]]
        else:
            chosen = max(
                (by_id[key] for key in owners),
                key=lambda row: (row["status"] == "active", _stamp(row["updated_at"]), row["vcenter_id"]),
            )
        raw = json.dumps([*endpoint, partition], separators=(",", ":")).encode()
        groups.append(EnvironmentGroup(
            db_path=db_path,
            key=hashlib.sha256(raw).hexdigest(),
            representative_id=chosen["vcenter_id"],
            member_ids=tuple(sorted(owners)),
            run_ids=tuple(row["run_id"] for row in records),
            display_name=environment_display_name(chosen["name"], archive_address(chosen["host"], chosen["port"])),
            instance_uuid=partition if partition in observed else None,
            first_time=(records[-1]["stamp"] if records else chosen["created_at"]) or "",
            last_time=(records[0]["stamp"] if records else chosen["updated_at"]) or "",
        ))
    groups.sort(key=lambda group: (bool(group.run_ids), _stamp(group.last_time), group.key), reverse=True)
    for index in range(1, len(groups)):
        group = groups[index]
        day = group.first_time[5:10]
        if day:
            groups[index] = replace(group, display_name=f"{group.display_name}（{day} 起）")
    return groups


def read_environment_groups(db_path):
    path = Path(db_path).resolve()
    if not path.is_file():
        return ()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"vcenters", "inspection_runs", "inventory_objects"} <= tables:
            return ()
        archives = conn.execute(
            "SELECT vcenter_id,name,host,port,status,created_at,updated_at FROM vcenters"
        ).fetchall()
        tasks = conn.execute(
            "SELECT run_id,vcenter_id,COALESCE(finished_at,updated_at,created_at) stamp FROM inspection_runs"
        ).fetchall()
        instances = defaultdict(set)
        for run_id, key in conn.execute("SELECT run_id,object_key FROM inventory_objects WHERE object_type='vCenter'"):
            value = str(key or "").strip().casefold()
            if INSTANCE_UUID_PATTERN.fullmatch(value):
                instances[run_id].add(value)
    by_endpoint = defaultdict(list)
    by_archive = defaultdict(list)
    for task in tasks:
        by_archive[task["vcenter_id"]].append(task)
    for archive in archives:
        try:
            endpoint = normalize_vcenter_address(archive["host"], archive["port"])
            key = (endpoint.host.casefold(), endpoint.port)
        except (TypeError, ValueError):
            key = (archive["vcenter_id"], None)
        by_endpoint[key].append(archive)
    groups = []
    for key, rows in by_endpoint.items():
        records = [task for archive in rows for task in by_archive[archive["vcenter_id"]]]
        groups.extend(_endpoint_groups(path, key, rows, records, instances))
    return tuple(sorted(groups, key=lambda g: (bool(g.run_ids), _stamp(g.last_time), g.key), reverse=True))


def select_environment_group(groups, *, group_key=None, environment_id=None):
    if group_key:
        return next((group for group in groups if group.key == group_key), None)
    if environment_id:
        return next((group for group in groups if environment_id in group.member_ids), None)
    return next(iter(groups), None)
