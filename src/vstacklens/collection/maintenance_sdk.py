"""Read and interpret standard maintenance evidence from the vSphere SDK."""
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import NamedTuple

from vstacklens.collection.property_snapshot import SnapshotCancelledError
from vstacklens.collection.soap_read_recovery import CollectionSessionLost


GB = 1024 ** 3
UNEXPECTED_SHUTDOWN_REASONS = {
    "crash", "psod", "kernel panic", "unexpected shutdown", "unplanned shutdown",
    "unexpected reboot", "unplanned reboot", "power loss", "unexpected power loss",
}
MANUAL_HOST_TASKS = {
    "hostsystem.reboot", "host.reboot", "hostsystem.shutdown", "host.shutdown",
    "hostsystem.entermaintenancemode", "host.entermaintenancemode",
}


def optional_read(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except (SnapshotCancelledError, CollectionSessionLost):
        raise
    except Exception:  # An optional capability may be unsupported or forbidden.
        return None


def field(obj, name):
    return optional_read(getattr, obj, name, None)


def sequence(value):
    return value if isinstance(value, (list, tuple)) else None


def moid(obj):
    return str(field(obj, "_moId") or "")


def name(obj):
    return str(field(obj, "name") or moid(obj))


def utc(value):
    if isinstance(value, datetime) and value.utcoffset() is not None:
        return value.astimezone(UTC)
    return None


class ClockSample(NamedTuple):
    timestamp: datetime
    midpoint: float
    uncertainty: float


def sample_clock(query):
    start = monotonic()
    value = utc(optional_read(query))
    end = monotonic()
    return ClockSample(value, (start + end) / 2, (end - start) / 2) if value is not None else None


def host_clock_offset(host, reference):
    if reference is None:
        return None
    manager = field(field(host, "configManager"), "dateTimeSystem")
    query = field(manager, "QueryDateTime")
    sample = sample_clock(query) if callable(query) else None
    if sample is None:
        return None
    offset = (sample.timestamp - reference.timestamp).total_seconds() - (sample.midpoint - reference.midpoint)
    # The server timestamp is within each measured request, not necessarily at its midpoint.
    return max(0.0, abs(offset) - sample.uncertainty - reference.uncertainty)


def host_time_dns(config):
    services = sequence(field(field(config, "service"), "service"))
    ntp = next((field(row, "running") for row in services or () if field(row, "key") == "ntpd"), None)
    dns = field(field(config, "network"), "dnsConfig")
    addresses = sequence(field(dns, "address"))
    dns_count = None
    if addresses is not None and all(isinstance(value, str) and value.strip() for value in addresses):
        if addresses or field(dns, "dhcp") is False:
            dns_count = len(set(addresses))
    return {
        "ntp_service_running": ntp if isinstance(ntp, bool) else None,
        "host_dns_server_count": dns_count,
    }


class HardwareHealth(NamedTuple):
    issues: list[dict] | None
    unread_components: tuple[str, ...]
    storage_unreported: bool


def hardware_health(health, sensor_status):
    sensors = sequence(field(field(health, "systemHealthInfo"), "numericSensorInfo"))
    hardware = field(health, "hardwareStatusInfo")
    storage = sequence(field(hardware, "storageStatusInfo"))
    groups = (
        ("传感器", sensors, sensor_status),
        ("存储控制器或磁盘", storage, _hardware_status),
        ("内存", sequence(field(hardware, "memoryStatusInfo")), _hardware_status),
        ("CPU", sequence(field(hardware, "cpuStatusInfo")), _hardware_status),
    )
    observed = 0
    unread = []
    issues = []
    for label, components, status_of in groups:
        recognized = 0
        for component in components or ():
            status = status_of(component)
            if status not in {"red", "yellow", "green"}:
                continue
            recognized += 1
            if status != "green":
                component_name = field(component, "name") or field(component, "id") or label
                issues.append({"component": str(component_name), "component_type": label, "status": status})
        observed += recognized
        if not components or recognized < len(components):
            unread.append(label)
    return HardwareHealth(issues if observed else None, tuple(unread), storage is not None and not storage)


def _hardware_status(item):
    status = field(item, "status")
    return str(field(status, "key") or status or "").strip().casefold()


def shared_datastore_types(datastores):
    datastores = sequence(datastores)
    if datastores is None:
        return None
    types = set()
    unknown = False
    for datastore in datastores:
        summary = field(datastore, "summary")
        shared = field(summary, "multipleHostAccess")
        kind = str(field(summary, "type") or "").casefold()
        if shared is True or kind == "vsan":
            if kind:
                types.add(kind)
            else:
                unknown = True
        elif shared is not False:
            unknown = True
    # A confirmed shared non-vSAN datastore is sufficient for both checks to apply.
    return types if not unknown or types - {"vsan"} else None


def ha_storage_checks(cluster, das, shared_types, *, read_heartbeat):
    enabled = field(das, "enabled")
    has_other_shared = bool(shared_types - {"vsan"}) if shared_types is not None else None
    heartbeat_applicable = False if enabled is False or shared_types == {"vsan"} else (True if enabled is True and shared_types is not None else None)
    heartbeat_names = None
    if heartbeat_applicable and read_heartbeat:
        read_runtime = field(cluster, "RetrieveDasAdvancedRuntimeInfo")
        info = optional_read(read_runtime) if callable(read_runtime) else None
        datastores = sequence(field(info, "heartbeatDatastoreInfo"))
        if datastores is not None:
            refs = [field(row, "datastore") for row in datastores]
            if all(moid(ref) for ref in refs):
                heartbeat_names = [name(ref) for ref in {moid(ref): ref for ref in refs}.values()]
    vmcp_applicable = False if enabled is False or has_other_shared is False else (
        True if enabled is True and has_other_shared is True else None
    )
    protection = field(field(das, "defaultVmSettings"), "vmComponentProtectionSettings")
    master = field(das, "vmComponentProtecting")
    apd = field(protection, "vmStorageProtectionForAPD")
    pdl = field(protection, "vmStorageProtectionForPDL")
    missing_responses = None
    if vmcp_applicable:
        if master == "disabled":
            missing_responses = ["APD", "PDL"]
        elif master == "enabled":
            missing_responses = [label for label, state in (("APD", apd), ("PDL", pdl)) if state == "disabled"]
            if not missing_responses and (apd not in {"warning", "restartConservative", "restartAggressive"}
                                          or pdl not in {"warning", "restartAggressive", "restartConservative", "restart"}):
                missing_responses = None
    return {
        "ha_heartbeat_applicable": heartbeat_applicable,
        "ha_heartbeat_observed_count": None if heartbeat_names is None else len(heartbeat_names),
        "ha_heartbeat_observed_names": heartbeat_names,
        "ha_vmcp_applicable": vmcp_applicable,
        "ha_vmcp_missing_responses": missing_responses,
        "ha_vmcp_issue_count": None if missing_responses is None else len(missing_responses),
    }


def _placement(vms):
    items = sequence(vms)
    if items is None:
        return {}, False
    locations = {}
    complete = True
    for vm in items:
        runtime = field(vm, "runtime")
        power = field(runtime, "powerState")
        if power in {"poweredOff", "suspended"}:
            continue
        host = moid(field(runtime, "host"))
        if power != "poweredOn" or not host or not moid(vm):
            complete = False
            continue
        locations[moid(vm)] = (host, name(vm))
    return locations, complete


def drs_placement(config, vim):
    rules = sequence(field(config, "rule"))
    if rules is None:
        return None
    groups = {field(group, "name"): group for group in sequence(field(config, "group")) or () if field(group, "name")}
    issues, complete = [], True
    for rule in rules:
        enabled = field(rule, "enabled")
        if enabled is False:
            continue
        if enabled is not True:
            complete = False
            continue
        if isinstance(rule, (vim.cluster.AffinityRuleSpec, vim.cluster.AntiAffinityRuleSpec)):
            placements, known = _placement(field(rule, "vm"))
            hosts = [location[0] for location in placements.values()]
            affinity = isinstance(rule, vim.cluster.AffinityRuleSpec)
            if affinity:
                affected = list(placements.values()) if len(set(hosts)) > 1 else []
                label = "虚拟机应在同一主机"
            else:
                duplicates = {host for host, count in Counter(hosts).items() if count > 1}
                affected = [location for location in placements.values() if location[0] in duplicates]
                label = "虚拟机应分布在不同主机"
        elif isinstance(rule, vim.cluster.VmHostRuleInfo):
            placements, known = _placement(field(groups.get(field(rule, "vmGroupName")), "vm"))
            affected = []
            label = "虚拟机应遵循指定的主机组"
            for attr, affinity in (("affineHostGroupName", True), ("antiAffineHostGroupName", False)):
                group_name = field(rule, attr)
                if not group_name:
                    continue
                members = sequence(field(groups.get(group_name), "host"))
                if members is None or not all(moid(member) for member in members):
                    known = False
                    continue
                allowed = {moid(member) for member in members}
                affected.extend(location for location in placements.values() if (location[0] in allowed) != affinity)
        else:
            # Other placement rule types are outside this check.
            continue
        complete &= known
        if affected:
            issues.append({"rule": str(field(rule, "name") or "未命名规则"), "policy": label,
                           "vms": sorted({vm_name for _, vm_name in affected}, key=str.casefold)})
    return issues if issues or complete else None


def recent_restart_evidence(content, hosts, vim, now):
    boundary = now - timedelta(days=7)
    window = timedelta(minutes=30)
    recent = {}
    results = {}
    for host in hosts:
        runtime = field(host, "runtime")
        boot = utc(field(runtime, "bootTime"))
        key = moid(host)
        if not key or field(runtime, "connectionState") != "connected" or boot is None or boot > now:
            continue
        results[key] = {
            "host_unplanned_restart_count": 0,
            "host_recent_boot_at": boot.isoformat() if boot >= boundary else None,
            "host_restart_unconfirmed": boot >= boundary,
            "host_unplanned_restart_times": [],
        }
        if boot >= boundary:
            recent[key] = boot
    query = field(field(content, "eventManager"), "QueryEvents")
    if not recent or not callable(query):
        return results
    limit = 1000
    spec = vim.event.EventFilterSpec(
        eventTypeId=["TaskEvent", "HostShutdownEvent", "EnteredMaintenanceModeEvent"],
        time=vim.event.EventFilterSpec.ByTime(beginTime=boundary - window, endTime=now),
        maxCount=limit,
    )
    events = sequence(optional_read(query, filter=spec))
    if events is None or len(events) >= limit:
        return results
    planned = {key: [] for key in recent}
    unexpected = {key: {} for key in recent}
    for event in events:
        info = field(event, "info")
        target = field(field(event, "host"), "host") or field(info, "entity")
        key = moid(target)
        stamp = utc(field(event, "createdTime"))
        if key not in recent or stamp is None or not boundary - window <= stamp <= now:
            continue
        user = field(event, "userName") or field(field(info, "reason"), "userName")
        task = str(field(info, "descriptionId") or "").casefold().removesuffix("_task")
        kind = type(event).__name__.rsplit(".", 1)[-1]
        if user and (task in MANUAL_HOST_TASKS or kind in {"HostShutdownEvent", "EnteredMaintenanceModeEvent"}):
            planned[key].append(stamp)
            continue
        reason = str(field(event, "reason") or "").strip().casefold()
        if kind == "HostShutdownEvent" and reason in UNEXPECTED_SHUTDOWN_REASONS and boundary <= stamp <= recent[key] + window:
            chain = field(event, "chainId")
            incident = ("chain", chain) if isinstance(chain, int) and chain > 0 else ("time", stamp)
            unexpected[key][incident] = min(stamp, unexpected[key].get(incident, stamp))
    for key, boot in recent.items():
        confirmed = sorted({stamp for stamp in unexpected[key].values()
                            if not any(abs(stamp - task_time) <= window for task_time in planned[key])})
        explained = any(abs(boot - stamp) <= window for stamp in [*planned[key], *confirmed])
        results[key].update(
            host_unplanned_restart_count=len(confirmed), host_restart_unconfirmed=not explained,
            host_unplanned_restart_times=[stamp.isoformat() for stamp in confirmed],
        )
    return results


def guest_disk_space(guest, power_state, template, system_vm, tools_installed):
    result = {"guest_disk_applicable": None, "guest_disk_min_free_percent": None, "guest_disk_space_details": None}
    if power_state in {"poweredOff", "suspended"} or template is True or system_vm or tools_installed is False:
        return {**result, "guest_disk_applicable": False}
    if power_state != "poweredOn" or tools_installed is not True:
        return result
    # The SDK may retain data from the last VMware Tools heartbeat.
    if field(guest, "toolsRunningStatus") != "guestToolsRunning":
        return result
    disks = sequence(field(guest, "disk"))
    if not disks:
        return result
    details, complete = [], True
    for disk in disks:
        capacity, free = field(disk, "capacity"), field(disk, "freeSpace")
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity <= 0:
            complete = False
            continue
        if capacity < 2 * GB:
            continue
        if not isinstance(free, int) or isinstance(free, bool) or not 0 <= free <= capacity or not field(disk, "diskPath"):
            complete = False
            continue
        details.append({
            "partition": str(field(disk, "diskPath")), "capacity_gb": capacity / GB,
            "free_gb": free / GB, "free_percent": 100 * free / capacity,
        })
    if not details and complete:
        return {**result, "guest_disk_applicable": False}
    minimum = min((row["free_percent"] for row in details), default=None)
    return {
        "guest_disk_applicable": True if details else None,
        "guest_disk_min_free_percent": minimum if complete or (minimum is not None and minimum < 10) else None,
        "guest_disk_space_details": details or None,
    }
