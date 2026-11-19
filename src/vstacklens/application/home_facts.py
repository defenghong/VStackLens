"""Display facts from the selected inspection. Category membership and grades come from its caliber."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import math


def cluster_storage(cluster, hosts, stores, *, name_is_unique=True):
    """Choose vSAN's own capacity or the stores mounted exclusively in a non-vSAN cluster."""
    name = cluster["object_name"]
    props = cluster["properties"]
    enabled = props.get("vsan_enabled")
    enabled = enabled if isinstance(enabled, bool) else None
    if not name_is_unique:
        return enabled, []
    exclusive = []
    vsan = []
    for store in stores:
        saved = store["properties"]
        attached = set(saved.get("datastore_cluster_names") or [])
        if attached == {name}:
            exclusive.append(store)
        kind = str(saved.get("datastore_type") or saved.get("datastore_filesystem_type") or "").casefold()
        is_vsan = saved.get("datastore_is_vsan")
        if is_vsan is False or (is_vsan is not True and kind != "vsan"):
            continue
        owner = set(saved.get("vsan_cluster_names") or []) or attached
        if owner == {name}:
            vsan.append(store)
    if enabled is None:
        host_states = [host["properties"].get("vsan_enabled") for host in hosts]
        if any(value is True for value in host_states):
            enabled = True
        elif host_states and len(host_states) == props.get("host_count") and all(v is False for v in host_states):
            enabled = False
        elif vsan:
            statuses = {
                store["properties"]["vsan_cluster_enabled"] for store in vsan
                if isinstance(store["properties"].get("vsan_cluster_enabled"), bool)
            }
            enabled = next(iter(statuses)) if len(statuses) == 1 else True if not statuses else None
    return enabled, vsan if enabled else exclusive


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if math.isfinite(value) and value >= 0 else None


def _identity(obj):
    if not obj.get("object_type") or not obj.get("object_key"):
        return None
    return str(obj["object_type"]), str(obj["object_key"])


def _stamp(alarm):
    raw = next((alarm.get(k) for k in ("triggered_at", "trigger_time", "time", "timestamp") if alarm.get(k)), None)
    try:
        parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _count_label(count, members):
    if count is None:
        return "资料不足"
    types = {key[0] for key in members}
    units = {
        "VirtualMachine": "台虚拟机", "HostSystem": "台主机", "ClusterComputeResource": "个集群",
        "Datastore": "个数据存储", "vCenter": "个 vCenter",
    }
    unit = units.get(next(iter(types)), "个对象") if len(types) == 1 else "个对象"
    return f"{count:g} {unit}"


def _snapshot_fact(members, observations, complete):
    ages = {}
    counts = {}
    for key, rows in observations.items():
        known_counts = set()
        for row in rows:
            age = _number(row.get("snapshot_age_days_max"))
            if age is not None:
                ages[key] = max(ages.get(key, age), age)
            snapshots = row.get("snapshots")
            # Repeated rules for one VM carry the same list. An empty/faulted
            # detail on a failed snapshot check cannot certify zero snapshots.
            if isinstance(snapshots, list) and snapshots and all(isinstance(s, dict) for s in snapshots):
                known_counts.add(len(snapshots))
        if len(known_counts) == 1:
            counts[key] = known_counts.pop()
    facts = []
    if ages:
        key = max(ages, key=lambda member: (ages[member], members[member]))
        prefix = "最久" if complete and len(ages) == len(members) else "已记录的最长保留时间"
        name = f"（{members[key]}）" if members[key] else ""
        facts.append(f"{prefix} {ages[key]:g} 天{name}")
    if complete and members and len(counts) == len(members):
        facts.append(f"共 {sum(counts.values())} 个快照")
    return "，".join(facts)


def _alarm_fact(observations):
    if len(observations) != 1:
        return ""
    rows = next(iter(observations.values()))
    counts = {_number(row.get("red_alarm_count")) for row in rows} - {None}
    if len(counts) != 1:
        return ""
    count = counts.pop()
    caption = f"{count:g} 条红色告警"
    for row in rows:
        alarms = row.get("active_red_alarms")
        if not isinstance(alarms, list) or not alarms or len(alarms) != count:
            continue
        if not all(isinstance(alarm, dict) for alarm in alarms):
            continue
        if len(alarms) == 1:
            earliest = alarms[0]
        elif all(_stamp(alarm) is not None for alarm in alarms):
            earliest = min(alarms, key=_stamp)
        else:
            continue
        if earliest.get("entity_name"):
            return caption + "，最早涉及 " + str(earliest["entity_name"])
    return caption


def _category_fact(category, sources):
    count = _number(category.get("affected_object_count"))
    members = {}
    for obj in category.get("affected_objects") or []:
        key = _identity(obj)
        if key is not None:
            members[key] = str(obj.get("object_name") or "")
    complete = count is not None and len(members) == count
    fallback = _count_label(count, members)
    names = sorted({value for value in members.values() if value}, key=str.casefold)
    kind = category.get("category_id")
    observations = defaultdict(list)
    for row in sources:
        key = _identity(row)
        if key in members:
            evidence = row.get("evidence") or {}
            detail = evidence.get("observed_detail") or row.get("observed_detail")
            if isinstance(detail, dict):
                observations[key].append(detail)
    if complete and len(members) == 1:
        notes = {note for rows in observations.values() for row in rows
                 if isinstance(note := row.get("maintenance_summary_zh"), str) and note}
        if len(notes) == 1:
            return next(iter(notes))
    if kind == "VM-SNAPSHOT":
        return _snapshot_fact(members, observations, complete) or fallback
    if kind == "VC-ALARMS":
        return _alarm_fact(observations) or fallback
    if kind == "CLUSTER-HA" and names:
        return "、".join(names)
    if kind == "VM-CDROM" and names:
        prefix = f"{count:g} 台，" if count is not None else ""
        return prefix + "、".join(names[:2])
    if kind == "VM-LONG-POWERED-OFF":
        days = {}
        for key, details in observations.items():
            for detail in details:
                value = _number(detail.get("powered_off_days"))
                if value is not None:
                    days[key] = max(value, days.get(key, value))
        if days:
            prefix = f"{count:g} 台，" if count is not None else ""
            label = "最久关机" if complete and len(days) == len(members) else "已记录的最长关机时间"
            return f"{prefix}{label} {max(days.values()):g} 天"
    return fallback


def attention_facts(caliber):
    """Use only identities selected by the existing category and its own run's rule evidence."""
    run_id = caliber.get("run_id")
    grouped = defaultdict(list)
    if run_id:
        for row in caliber.get("findings") or []:
            evidence = row.get("evidence") or {}
            if row.get("result_status", "failed") != "failed":
                continue
            if row.get("run_id", run_id) != run_id or evidence.get("run_id", run_id) != run_id:
                continue
            grouped[row.get("category_id")].append(row)
    return {
        category["category_id"]: _category_fact(category, grouped.get(category["category_id"], []))
        for category in caliber.get("categories") or [] if category.get("category_id")
    }
