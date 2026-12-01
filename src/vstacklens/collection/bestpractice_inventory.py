"""Best-practice projection of a fresh, read-only vSphere SDK session."""
from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
import re

from vstacklens.collection import bestpractice_network, bestpractice_v2, maintenance_sdk, standard_network, vsan_standard_health
from vstacklens.collection.dvs_checks import distributed_switch_checks
from vstacklens.collection.maintenance_sdk import field, moid, name, optional_read, sequence
from vstacklens.collection.property_snapshot import SnapshotCancelledError
from vstacklens.collection.soap_read_recovery import CollectionSessionLost
from vstacklens.inventory.system_vm import classify_system_vm
from vstacklens.inventory.vm_roles import capture_vm_identity

MISSING = object()
NETWORK = "bp_network"


class BestPracticeScopeError(RuntimeError):
    """The endpoint was reachable but is outside the first rulepack's scope."""


def snapshot_paths(plan, vim):
    """Select only fields used by the requested evidence groups."""
    paths = set().union(*plan.properties.values())
    result = {vim.ManagedEntity: ("name", "parent"),
              vim.ClusterComputeResource: ("configurationEx",)}
    net = NETWORK in paths
    host_paths = plan.properties.get("HostSystem", set())
    cluster_config = bool(paths & {"bp_cluster_config", "ha_heartbeat_observed_count", "ha_vmcp_issue_count"})
    if net or cluster_config or paths & {"bp_vsan_config", "bp_vsan_resync_throttle"}:
        result[vim.ClusterComputeResource] += ("host",)
    if cluster_config:
        result[vim.ClusterComputeResource] += ("summary", "datastore")
    if net or host_paths or cluster_config or "bp_vsan_config" in paths or bestpractice_v2.requested_keys(paths, bestpractice_v2.VM_OPTION):
        names = ["config", "runtime"]
        if net or host_paths & {"host_clock_offset_seconds", "host_certificate_days_remaining", "bp_host_core_dump"}:
            names.append("configManager")
        if cluster_config:
            names.append("summary")
        result[vim.HostSystem] = tuple(names)
    if paths & {"bp_vm_config", NETWORK, "bp_vm_periodic_sync"} or bestpractice_v2.requested_keys(paths, bestpractice_v2.VM_OPTION):
        result[vim.VirtualMachine] = ("config", "runtime", "guest")
        if "bp_vm_config" in paths:
            result[vim.VirtualMachine] += ("snapshot",)
    if paths & {"bp_storage", "bp_nfs_mounts"} or net:
        result[vim.Datastore] = ("summary", "info")
        if net or "bp_nfs_mounts" in paths:
            result[vim.Datastore] += ("host",)
    if net:
        result[vim.DistributedVirtualSwitch] = ("config", "uuid")
        if "dvs_health_issue_count" in paths:
            result[vim.DistributedVirtualSwitch] += ("runtime",)
        result[vim.dvs.DistributedVirtualPortgroup] = ("config", "key")
    return result


def _supported_version(version):
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)*", str(version or ""))
    if not match:
        return False
    release = tuple(int(x or 0) for x in match.groups())
    return (6, 5, 0) <= release <= (8, 0, 3)


def _check_stop(collector):
    collector._check_soap_session()
    if collector.cancel_requested():
        raise SnapshotCancelledError("最佳实践巡检已取消")


def _discover(content, classes, collector):
    """Traverse inventory in the default PropertyCollector, without views."""
    from pyVmomi import vim, vmodl

    pc = vmodl.query.PropertyCollector

    def refs(*names):
        return [pc.SelectionSpec(name=n) for n in names]

    traversals = [
        pc.TraversalSpec(name="folders", type=vim.Folder, path="childEntity", skip=False,
                         selectSet=refs("folders", "hosts", "vms", "storage", "networks",
                                        "computeHosts", "computePool", "poolChildren", "poolVMs")),
        *[pc.TraversalSpec(name=step, type=vim.Datacenter, path=path, skip=False, selectSet=refs("folders"))
          for step, path in (("hosts", "hostFolder"), ("vms", "vmFolder"),
                             ("storage", "datastoreFolder"), ("networks", "networkFolder"))],
        pc.TraversalSpec(name="computeHosts", type=vim.ComputeResource, path="host", skip=False),
        pc.TraversalSpec(name="computePool", type=vim.ComputeResource, path="resourcePool", skip=False,
                         selectSet=refs("poolChildren", "poolVMs")),
        pc.TraversalSpec(name="poolChildren", type=vim.ResourcePool, path="resourcePool", skip=False,
                         selectSet=refs("poolChildren", "poolVMs")),
        pc.TraversalSpec(name="poolVMs", type=vim.ResourcePool, path="vm", skip=False),
    ]
    if vim.DistributedVirtualSwitch in classes:
        traversals[0].selectSet.append(pc.SelectionSpec(name="dvPortgroups"))
        traversals.append(pc.TraversalSpec(name="dvPortgroups", type=vim.DistributedVirtualSwitch,
                                           path="portgroup", skip=False))
    root, reader = field(content, "rootFolder"), field(content, "propertyCollector")
    if root is None or reader is None:
        raise RuntimeError("无法取得 vCenter 清单根目录或属性采集器。")
    spec = pc.FilterSpec(
        propSet=[pc.PropertySpec(type=cls, all=False, pathSet=["name"]) for cls in classes],
        objectSet=[pc.ObjectSpec(obj=root, skip=True, selectSet=traversals)],
        reportMissingObjectsInResults=True,
    )
    found = {cls: {} for cls in classes}
    missing_names = 0
    tokens = set()
    token = None
    try:
        page = reader.RetrievePropertiesEx([spec], pc.RetrieveOptions(maxObjects=500))
        while page is not None:
            token = page.token or None
            _check_stop(collector)
            for row in page.objects or ():
                for cls in classes:
                    if isinstance(row.obj, cls) and (key := moid(row.obj)):
                        found[cls][key] = row.obj
                        missing_names += bool(row.missingSet)
                        break
            if token is None:
                break
            if token in tokens:
                raise RuntimeError("vCenter 清单属性分页未完成。")
            tokens.add(token)
            page = reader.ContinueRetrievePropertiesEx(token)
            if page is None:
                raise RuntimeError("vCenter 未返回下一页清单。")
    finally:
        if token is not None and callable(cleanup := field(reader, "CancelRetrievePropertiesEx")):
            optional_read(cleanup, token)
    return {cls: list(items.values()) for cls, items in found.items()}, missing_names


def _read(obj, attr):
    try:
        return getattr(obj, attr)
    except (CollectionSessionLost, SnapshotCancelledError):
        raise
    except Exception:
        return MISSING


def _note(notes, source, message):
    notes.append(f"{source}：{message}")


def _read_object(collector, objects, sdk, kind, read, notes):
    _check_stop(collector)
    try:
        result = {
            "object_type": kind, "object_key": moid(sdk), "object_name": name(sdk),
            "object_path": collector._inventory_path(sdk) or name(sdk), "properties": read(sdk),
        }
    except (CollectionSessionLost, SnapshotCancelledError):
        raise
    except Exception:
        result = collector._failed_inventory_object(sdk, kind)
        _note(notes, result["object_name"], "部分配置无法读取，相关检查记为无法判断。")
    objects.append(result)
    return result["properties"]


def _one_service(config, key):
    services = sequence(field(field(config, "service"), "service"))
    item = next((row for row in services or () if field(row, "key") == key), None)
    policy = field(item, "policy")
    return (
        _bool(field(item, "running")),
        policy == "on" if policy in {"on", "off", "automatic"} else None,
        policy,
    )


def _number(value):
    if type(value) is int:
        return value
    try:
        return int(value) if isinstance(value, str) else None
    except ValueError:
        return None


def _scratch(current):
    if isinstance(current, str):
        if current.startswith("/vmfs/volumes/") or re.match(r"^\[[^]]+\]\s", current):
            return True
        if current.startswith(("/tmp/", "/var/run/", "/ramdisk/")):
            return False
    return None


def _bool(value):
    return value if isinstance(value, bool) else None


def _host_config(collector, host, config, options):
    ntp_servers = sequence(field(field(field(config, "dateTimeInfo"), "ntpConfig"), "server"))
    dns = field(field(config, "network"), "dnsConfig")
    dns_servers = sequence(field(dns, "address"))
    ntp = _one_service(config, "ntpd")
    ssh = _one_service(config, "TSM-SSH")
    shell = _one_service(config, "TSM")
    scratch_current = options.get("ScratchConfig.CurrentScratchLocation")
    lockdown = field(config, "lockdownMode")
    power = optional_read(collector._host_power_policy, host) or {}
    return {
        "ntp_servers": list(ntp_servers) if ntp_servers is not None else None,
        "ntp_count": _server_count(ntp_servers), "ntp_running": ntp[0], "ntp_autostart": ntp[1], "ntp_policy": ntp[2],
        "dns_servers": list(dns_servers) if dns_servers is not None else None,
        "dns_count": _server_count(dns_servers) if dns_servers or field(dns, "dhcp") is False else None,
        "dns_hostname": field(dns, "hostName"), "dns_domain": field(dns, "domainName"),
        "scratch_configured": options.get("ScratchConfig.ConfiguredScratchLocation"), "scratch_current": scratch_current,
        "scratch_persistent": _scratch(scratch_current),
        "ssh_running": ssh[0], "ssh_autostart": ssh[1], "ssh_policy": ssh[2],
        "shell_running": shell[0], "shell_autostart": shell[1], "shell_policy": shell[2],
        "shell_idle_timeout": _number(options.get("UserVars.ESXiShellInteractiveTimeOut")),
        "shell_timeout": _number(options.get("UserVars.ESXiShellTimeOut")),
        "syslog_targets": collector._syslog_targets(options) if "Syslog.global.logHost" in options else None,
        "lockdown_enabled": lockdown != "lockdownDisabled" if lockdown in {"lockdownDisabled", "lockdownNormal", "lockdownStrict"} else None,
        "lockdown_mode": lockdown, "power_policy": power.get("policy"), "power_high_performance": power.get("high_performance"),
    }


def _server_count(values):
    if values is None or any(not isinstance(x, str) or not x.strip() for x in values):
        return None
    return len({x.strip() for x in values})


def _host_certificate(collector, host, config, now):
    parsed = collector._host_pem_certificate(field(config, "certificate"))
    if parsed:
        return {"host_certificate_days_remaining": parsed.get("days_remaining"), "host_certificate_not_after": parsed.get("not_after")}
    manager = field(field(host, "configManager"), "certificateManager")
    cert = field(manager, "certificateInfo")
    valid = collector._parse_datetime(field(cert, "notAfter") or field(cert, "validTo"))
    valid = valid.replace(tzinfo=UTC) if valid and valid.tzinfo is None else valid
    return {"host_certificate_days_remaining": (valid-now).days if valid else None,
            "host_certificate_not_after": valid.isoformat() if valid else None}


def _luns(config):
    storage = field(config, "storageDevice")
    luns = sequence(field(field(storage, "multipathInfo"), "lun"))
    if luns is None:
        return None, None
    names = {field(row, "key"): field(row, "canonicalName") for row in sequence(field(storage, "scsiLun")) or ()}
    records = []
    dead = 0
    complete = True
    for lun in luns:
        paths = sequence(field(lun, "path"))
        states = [field(p, "pathState") for p in paths or ()]
        states_known = paths is not None and all(isinstance(s, str) and s for s in states)
        complete &= states_known
        dead += states.count("dead")
        key = field(lun, "lun") or field(lun, "key") or field(lun, "id")
        records.append({
            "label": names.get(key) or str(key or "未识别 LUN"), "lun": str(key) if key else None,
            "psp": field(field(lun, "policy"), "policy"),
            "path_count": len(paths) if paths is not None else None,
            "active_paths": states.count("active") if states_known else None,
            "dead_paths": states.count("dead") if states_known or "dead" in states else None,
        })
    return records, dead if complete or dead else None


def _datastore(store):
    summary = field(store, "summary")
    info = field(store, "info")
    capacity, free = field(summary, "capacity"), field(summary, "freeSpace")
    uncommitted = field(summary, "uncommitted")
    valid = type(capacity) is int and capacity > 0 and type(free) is int and 0 <= free <= capacity
    kind = str(field(summary, "type") or "").casefold() or None
    return {
        "datastore_type": kind, "is_vsan_datastore": kind == "vsan" if kind else None,
        "capacity_bytes": capacity, "free_bytes": free,
        "used_pct": 100*(capacity-free)/capacity if valid else None,
        "free_pct": 100*free/capacity if valid else None,
        "thin_overcommit_percent": 100*(capacity-free+uncommitted)/capacity
            if valid and type(uncommitted) is int and uncommitted >= 0 else None,
        "vmfs_major": field(field(info, "vmfs"), "majorVersion"), "accessible": _bool(field(summary, "accessible")),
        "sioc_enabled": _bool(field(field(store, "iormConfiguration"), "enabled")),
    }


def _version_pair(host):
    product = field(field(host, "config"), "product") or field(field(field(host, "summary"), "config"), "product")
    return field(product, "version"), field(product, "build")


def _consistent(values):
    known = {value for value in values if value is not None}
    return False if len(known) > 1 else True if values and None not in values else None


def _admission_policy(das):
    policy = field(das, "admissionControlPolicy")
    if policy is None:
        return None
    params = {key: field(policy, key) for key in (
        "cpuFailoverResourcesPercent", "memoryFailoverResourcesPercent", "failoverLevel", "autoComputePercentages")}
    slot = field(policy, "slotPolicy")
    params["slot_policy"] = {"cpu_mhz": field(slot, "cpu"), "memory_mb": field(slot, "memory"),
                             "type": type(slot).__name__.split(".")[-1]} if slot is not None else None
    hosts = sequence(field(policy, "failoverHosts"))
    params["failover_hosts"] = [name(h) for h in hosts] if hosts is not None else None
    return {"type": type(policy).__name__.split(".")[-1], **params}


def _cluster(cluster, paths):
    cfg = field(cluster, "configurationEx")
    das = field(cfg, "dasConfig")
    drs = field(cfg, "drsConfig")
    summary = field(cluster, "summary")
    members = sequence(field(cluster, "host"))
    builds = [_version_pair(host) for host in members or ()]
    cpus = [field(field(field(host, "summary"), "hardware"), "cpuModel") for host in members or ()]
    evc_key = _read(summary, "currentEVCModeKey")
    monitoring = field(das, "hostMonitoring")
    options = sequence(field(das, "option"))
    enabled = _bool(field(field(cfg, "vsanConfigInfo"), "enabled"))
    props = {
        "vsan_enabled": enabled, "cluster_host_count": None if members is None else len(members),
        "host_builds": [{"host": name(h), "version": v, "build": b} for h, (v, b) in zip(members or (), builds, strict=True)],
        "build_consistent": _consistent([tuple(pair) if all(pair) else None for pair in builds]),
        "cpu_models": cpus, "cpu_consistent": _consistent(cpus),
        "evc_enabled": bool(evc_key) if evc_key is not MISSING else None,
        "ha_enabled": _bool(field(das, "enabled")), "admission_enabled": _bool(field(das, "admissionControlEnabled")),
        "admission_policy": _admission_policy(das), "host_monitoring": monitoring == "enabled" if monitoring in {"enabled", "disabled"} else None,
        "vm_monitoring": field(das, "vmMonitoring"), "restart_priority": field(field(das, "defaultVmSettings"), "restartPriority"),
        "isolation_addresses": None if options is None else {
            field(o, "key"): field(o, "value") for o in options if re.fullmatch(r"das\.isolationaddress\d*", str(field(o, "key") or ""), re.I)},
        "drs_enabled": _bool(field(drs, "enabled")), "drs_mode": field(drs, "defaultVmBehavior"),
        "drs_vmotion_rate": field(drs, "vmotionRate"),
    }
    if paths & {"ha_heartbeat_observed_count", "ha_vmcp_issue_count"}:
        shared = maintenance_sdk.shared_datastore_types(field(cluster, "datastore"))
        props.update(maintenance_sdk.ha_storage_checks(cluster, das, shared, read_heartbeat="ha_heartbeat_observed_count" in paths))
    return props



def _snapshot_facts(vm, now):
    snapshot = _read(vm, "snapshot")
    if snapshot is MISSING:
        return None, None
    if snapshot is None:
        return 0, 0
    roots = sequence(field(snapshot, "rootSnapshotList"))
    if roots is None:
        return None, None
    queue = [(node, 1) for node in roots]
    depth_max = 0
    oldest = 0.0
    complete = True
    while queue:
        node, depth = queue.pop()
        depth_max = max(depth_max, depth)
        stamp = maintenance_sdk.utc(field(node, "createTime"))
        if stamp is None:
            complete = False
        else:
            oldest = max(oldest, (now-stamp).total_seconds()/86400)
        children = sequence(field(node, "childSnapshotList"))
        queue.extend((child, depth+1) for child in children or ())
    return oldest if complete else None, depth_max


def _vm_devices(config, vim):
    devices = sequence(field(field(config, "hardware"), "device"))
    if devices is None:
        return None, None, None
    nics, controllers, removable = [], [], []
    for device in devices:
        kind = type(device).__name__.split(".")[-1]
        if isinstance(device, vim.vm.device.VirtualEthernetCard):
            nics.append(kind.removeprefix("Virtual"))
        elif isinstance(device, vim.vm.device.VirtualSCSIController):
            controllers.append(kind.removeprefix("Virtual"))
        elif isinstance(device, (vim.vm.device.VirtualCdrom, vim.vm.device.VirtualFloppy)):
            backing = field(device, "backing")
            state = _bool(field(field(device, "connectable"), "connected"))
            mounted = isinstance(backing, vim.vm.device.VirtualCdrom.IsoBackingInfo) or (
                isinstance(device, vim.vm.device.VirtualFloppy) and bool(field(backing, "fileName")))
            removable.append({"type": "CD-ROM" if isinstance(device, vim.vm.device.VirtualCdrom) else "软驱",
                              "connected": state, "image": field(backing, "fileName") if mounted else None,
                              "active": True if mounted else state})
    return nics, controllers, removable


def _vm_identity(vm, config, endpoint):
    guest = field(vm, "guest")
    identity = {**capture_vm_identity(vm, config=config),
                "guest_ip": field(guest, "ipAddress"), "guest_hostname": field(guest, "hostName")}
    recognized = classify_system_vm(name(vm), identity, vcenter_addresses=(endpoint,)).recognized
    return True if recognized else False if config is not None else None


def _vm(collector, vm, vim, now, system):
    config, guest, runtime = field(vm, "config"), field(vm, "guest"), field(vm, "runtime")
    power_state = field(runtime, "powerState")
    version = field(config, "version")
    installed, tools_status = collector._vmware_tools_install_state(guest)
    tools_running = field(guest, "toolsRunningStatus")
    tools_version = field(guest, "toolsVersionStatus2") or field(guest, "toolsVersionStatus")
    age, depth = _snapshot_facts(vm, now)
    nic, scsi, removable = _vm_devices(config, vim)
    connected = (bestpractice_network._combine(row["active"] for row in removable)
                 if removable is not None else None)
    outdated = {"guestToolsNeedUpgrade", "guestToolsSupportedOld", "guestToolsTooOld", "toolsOld"}
    current = {"guestToolsCurrent", "guestToolsSupportedNew", "guestToolsUnmanaged", "toolsOk"}
    return {
        "is_system_vm": system, "is_template": _bool(field(config, "template")),
        "powered_on": power_state == "poweredOn" if power_state in {"poweredOn", "poweredOff", "suspended"} else None,
        "nic_types": nic, "scsi_controllers": scsi, "removable_devices": removable, "removable_connected": connected,
        "hardware_version": version, "hardware_version_number": collector._hardware_version_number(version),
        "cpu_hot_add": _bool(field(config, "cpuHotAddEnabled")), "memory_hot_add": _bool(field(config, "memoryHotAddEnabled")),
        "cpu_limit_mhz": collector._resource_limit(field(config, "cpuAllocation")),
        "memory_limit_mb": collector._resource_limit(field(config, "memoryAllocation")),
        "tools_status": tools_status, "tools_running_status": tools_running, "tools_version_status": tools_version,
        "tools_running": False if installed is False else True if tools_running in {"guestToolsRunning", "guestToolsExecutingScripts"}
            else False if tools_running == "guestToolsNotRunning" else None,
        "tools_old": True if tools_version in outdated else False if tools_version in current else None,
        "snapshot_age_days": age, "snapshot_depth": depth, "consolidation_needed": _bool(field(runtime, "consolidationNeeded")),
    }


def _vm_port_usage(collector, vms, hosts, vim):
    assigned = defaultdict(set)
    covered = {moid(h): True for h in hosts}
    identities = {}
    groups_by_host = {}
    for host in hosts:
        groups = sequence(field(field(field(host, "config"), "network"), "portgroup"))
        standard = defaultdict(list)
        for group in groups or ():
            spec = field(group, "spec")
            standard[field(spec, "name")].append(field(spec, "vswitchName"))
        groups_by_host[moid(host)] = standard
    for vm in vms:
        _check_stop(collector)
        cfg = field(vm, "config")
        role = _vm_identity(vm, cfg, collector.host)
        identities[moid(vm)] = role
        if role is True or field(cfg, "template") is True:
            continue
        runtime = field(vm, "runtime")
        host = moid(field(runtime, "host"))
        if not host or host not in covered:
            if runtime is None:
                covered = dict.fromkeys(covered, False)
            continue
        devices = sequence(field(field(cfg, "hardware"), "device"))
        if devices is None:
            covered[host] = False
            continue
        for dev in devices:
            if not isinstance(dev, vim.vm.device.VirtualEthernetCard):
                continue
            backing = field(dev, "backing")
            port = field(backing, "port")
            uuid, key = field(port, "switchUuid"), field(port, "portgroupKey")
            if uuid and key:
                assigned[host].add((("distributed", uuid), key))
            elif isinstance(backing, vim.vm.device.VirtualEthernetCard.NetworkBackingInfo):
                label = field(backing, "deviceName") or name(field(backing, "network"))
                switches = groups_by_host[host].get(label, [])
                if len(switches) == 1 and switches[0]:
                    assigned[host].add((("standard", switches[0]), label))
                else:
                    covered[host] = False
            elif backing is None:
                covered[host] = False
    return assigned, covered, identities


def _peer_cert(collector, service):
    # Inspect the connected SDK transport's certificate without making a
    # second connection. An absent peer certificate is left unknown.
    pool = sequence(field(field(service, "_stub"), "pool")) or ()
    for connection, _ in pool:
        getter = field(field(connection, "sock"), "getpeercert")
        der = optional_read(getter, binary_form=True) if callable(getter) else None
        if der:
            decoded = optional_read(collector._decode_der_certificate, der)
            return optional_read(collector._certificate_details, decoded, der) or {}
    return {}


def _vsan_handles(collector, service):
    try:
        import vsanapiutils
    except ImportError:
        return {}
    version = optional_read(collector._resolve_vsan_api_version, vsanapiutils)
    return optional_read(collector._with_vsan_ssl_context, vsanapiutils.GetVsanVcMos,
                         field(service, "_stub"), version=version) or {}


def _all_flash(members, cfg):
    if field(cfg, "vsanEsaEnabled") is True:
        return True
    data = []
    for host in members or ():
        maps = sequence(field(field(field(field(host, "config"), "vsanHostConfig"), "storageInfo"), "diskMapping"))
        if maps is None:
            data.append(None)
            continue
        for group in maps:
            disks = sequence(field(group, "nonSsd"))
            if disks is None:
                data.append(None)
            else:
                data.extend(_bool(field(d, "ssd")) for d in disks)
    return False if False in data else True if data and None not in data else None


def _vsan(collector, cluster, props, handles, paths, notes):
    if props["vsan_enabled"] is not True:
        return {}
    _check_stop(collector)
    raw = field(field(cluster, "configurationEx"), "vsanConfigInfo")
    members = sequence(field(cluster, "host"))
    result = {}
    if "bp_vsan_config" in paths:
        cfg = optional_read(collector._with_vsan_ssl_context, collector._query_vsan_cluster_config,
                            handles.get("vsan-cluster-config-system"), cluster)
        eff = field(cfg, "dataEfficiencyConfig")
        enc = field(cfg, "dataEncryptionConfig")
        domains = sequence(field(field(raw, "faultDomainConfig"), "faultDomains"))
        if domains is None and members is not None:
            host_configs = [field(field(h, "config"), "vsanHostConfig") for h in members]
            if all(h is not None for h in host_configs):
                domains = sorted({n for h in host_configs if (n := field(field(h, "faultDomainInfo"), "name"))})
        method = field(handles.get("vsan-stretched-cluster-system"), "GetWitnessHosts")
        witness = sequence(optional_read(collector._with_vsan_ssl_context, method, cluster=cluster)) if callable(method) else None
        result.update({
            "has_witness": bool(witness) if witness is not None else None,
            "witness_hosts": None if witness is None else [
                name(field(item, "host")) or field(item, "hostUuid") or field(item, "preferredFaultDomainName")
                for item in witness],
            "vsan_stretched": bool(witness) and len(members) > 2 if witness is not None and members is not None else None,
            "vsan_dedup_enabled": _bool(field(eff, "dedupEnabled")),
            "vsan_compression_enabled": _bool(field(eff, "compressionEnabled")),
            "vsan_encryption_enabled": _bool(field(enc, "encryptionEnabled")),
            "vsan_fault_domain_count": len(domains) if domains is not None else None,
            "vsan_all_flash": _all_flash(members, cfg),
        })
        if cfg is None or witness is None:
            _note(notes, name(cluster), "部分 vSAN 配置或见证属性未由接口返回。")
    if "vsan_standard_health" in paths:
        _check_stop(collector)
        health = optional_read(collector._with_vsan_ssl_context, collector._query_vsan_health_summary,
                               handles.get("vsan-cluster-health-system"), cluster)
        checks = vsan_standard_health.read_checks(health)
        abnormal = [{"检查": r["label"] or "其他 vSAN 健康项", "状态": "失败" if r["status"] == "red" else "警告"}
                    for r in checks if r["status"] in {"red", "yellow"}]
        ok = bool(checks) and all(r["status"] in {"green","red","yellow","info","skipped"} for r in checks)
        result.update(vsan_standard_health=abnormal if checks else None,
                      vsan_health_failed_count=len(abnormal) if abnormal or ok else None)
    if "bp_vsan_policy" in paths:
        _check_stop(collector)
        state = optional_read(collector._with_vsan_ssl_context, collector._query_vsan_object_inventory,
                              handles.get("vsan-cluster-object-system"), cluster) or {}
        objects = state.get("objects") or []
        statuses = [str(item.get("spbm_compliance_status") or "").casefold().replace("_", "") for item in objects]
        known = [s for s in statuses if s in {"compliant", "noncompliant"}]
        result.update(policy_noncompliant_count=known.count("noncompliant") if known else None,
                      policy_checked_count=len(known) if known else None,
                      policy_observation_complete=bool(objects) and len(known) == len(objects))
        if not result["policy_observation_complete"]:
            _note(notes, name(cluster), "部分 vSAN 对象未返回可确认的策略合规状态。")
    return result



def _aggregate_network(cluster_members, cluster_props, host_props):
    # Use the standard vmkernel_consistency evidence contract, grouped by
    # observed service instead of the customer-specific port group name.
    for cluster, members in cluster_members:
        if members is None:
            continue
        known_hosts = []
        comparisons = defaultdict(list)
        vsan_vmks, vsan_hosts = [], []
        for member in members:
            host_id, label = moid(member), name(member)
            network = host_props.get(host_id, {}).get(NETWORK) or {}
            vmks = network.get("vmks")
            known_hosts.append(vmks is not None and all(v["role_group"] is not None for v in vmks))
            interfaces = [v for v in vmks or () if v["vsan_data"] is True]
            vsan_known = vmks is not None and all(v["vsan_data"] is not None for v in vmks)
            vsan_hosts.append({
                "label": label, "has_vsan_vmk": True if interfaces else False if vsan_known else None,
                "vmk_devices": [v["device"] for v in interfaces] if vsan_known or interfaces else None,
            })
            if not vsan_known:
                vsan_vmks.append({"label": label+" / vSAN 接口", "usable_count": None, "mtu": None,
                                  "active": None, "standby": None})
            for v in interfaces:
                vsan_vmks.append({"label": label+" / "+v["device"], "mtu": v["mtu"],
                                 "usable_count": v["usable_count"], "active": v["active"], "standby": v["standby"]})
            for vmk in vmks or ():
                roles = set(vmk["role_group"] or ())
                if "storage" in roles:
                    roles.remove("storage")
                    roles.update(vmk.get("storage_roles") or ())
                for role in roles:
                    comparisons[role].append((host_id, label, vmk))
        results = defaultdict(list)
        uncertain, compared = set(), set()
        for role, rows in comparisons.items():
            if len({h for h, _, _ in rows}) < 2:
                continue
            for dimension in ("mtu", "vlan"):
                known = [r for r in rows if r[2].get(dimension) is not None]
                if len(known) != len(rows):
                    uncertain.update(host for host, _, _ in rows)
                known_hosts_for_role = {host for host, _, _ in known}
                if len(known_hosts_for_role) < 2:
                    continue
                compared.update(known_hosts_for_role)
                first = known[0][2][dimension]
                if any(vmk[dimension] != first for _, _, vmk in known[1:]):
                    observed = [{"host": host, "device": v["device"], "value": v[dimension]} for _, host, v in known]
                    for host_id in known_hosts_for_role:
                        results[host_id].append({"role": role, "dimension": dimension, "observations": observed})
        for member in members:
            host_id = moid(member)
            if (target := host_props.get(host_id)) is None:
                continue
            issues = results[host_id]
            complete = all(known_hosts) and host_id not in uncertain
            target["vmkernel_consistency_issues"] = issues
            target["vmkernel_consistency_issue_count"] = len(issues) if issues or (host_id in compared and complete) else None
            target["vmkernel_consistency_applicable"] = True if issues or host_id in compared else False if complete else None
        props = cluster_props.get(moid(cluster), {})
        if props.get("vsan_enabled") is True:
            values = [v["mtu"] for v in vsan_vmks]
            props.update(bp_vsan_hosts=vsan_hosts, bp_vsan_vmks=vsan_vmks,
                         vsan_mtu_values=values, vsan_mtu_consistent=_consistent(values))


def _vcenter_fields(collector, service, props, paths, notes):
    if "bp_center_backup" in paths:
        props.update(backup_configured=None, backup_succeeded=None, backup_age_days=None)
        notes.append("当前只读 SOAP 接口不提供 vCenter 文件备份计划及任务结果。")
    if "bp_center_certificates" in paths:
        cert = _peer_cert(collector, service)
        props["bp_certificates"] = [
            {"label": "vCenter 服务证书", "not_after": cert.get("not_after"), "days_remaining": cert.get("days_remaining")},
            {"label": "STS 签名证书", "not_after": None, "days_remaining": None},
            {"label": "受信根证书", "not_after": None, "days_remaining": None},
        ]
        notes.append("当前只读 SOAP 接口不提供 STS 签名证书和受信根清单。")


def collect_bestpractice(collector, context, plan, service, content, snapshot, objects, progress, notes):
    """Called inside the existing collector session and property-cache scope."""
    from pyVmomi import vim

    about = field(content, "about")
    version = field(about, "version")
    if field(about, "apiType") != "VirtualCenter":
        raise BestPracticeScopeError("最佳实践巡检需要 vCenter 环境。")
    if not _supported_version(version):
        raise BestPracticeScopeError("第一版最佳实践巡检仅支持 vSphere 6.5 至 8.0 U3。")
    properties = {"version": version, "build": field(about, "build"), "connected": True}
    objects.append({
        "object_type": "vCenter", "object_key": str(field(about, "instanceUuid") or context.vcenter_id),
        "object_name": str(field(about, "name") or collector.host), "object_path": str(collector.host), "properties": properties,
    })
    paths = set().union(*plan.properties.values())
    types = [vim.ClusterComputeResource, vim.HostSystem, vim.Datastore, vim.VirtualMachine]
    if NETWORK in paths:
        types.extend([vim.DistributedVirtualSwitch, vim.dvs.DistributedVirtualPortgroup])
    _check_stop(collector)
    collector._emit_progress(progress, "正在读取对象清单", 20)
    sdk, missing_names = _discover(content, types, collector)
    if missing_names:
        notes.append(f"有 {missing_names} 个对象的部分清单属性未读取成功。")
    if snapshot is not None:
        for cls in types:
            _check_stop(collector)
            snapshot.prefetch(content.propertyCollector, sdk[cls])
    clusters, hosts, stores, vms = (sdk[cls] for cls in types[:4])
    dvs = sdk.get(vim.DistributedVirtualSwitch, [])
    groups = sdk.get(vim.dvs.DistributedVirtualPortgroup, [])
    _vcenter_fields(collector, service, properties, paths, notes)
    if "dvs_health_issue_count" in paths:
        properties.update(optional_read(distributed_switch_checks, dvs, groups, vim) or {})

    now = datetime.now(UTC)
    collector._emit_progress(progress, "正在读取集群和 vSAN 配置", 30)
    cluster_paths = plan.properties.get("ClusterComputeResource", set()) | (
        {"bp_vsan_config"} if "bp_vsan_config" in paths else set())
    vsan_paths = {"bp_vsan_config", "vsan_standard_health", "bp_vsan_policy"}
    cluster_members = [(c, sequence(field(c, "host"))) for c in clusters]
    host_to_cluster = {moid(h): c for c, members in cluster_members for h in members or ()}
    vsan_active = any(field(field(field(c, "configurationEx"), "vsanConfigInfo"), "enabled") is True for c in clusters)
    handles = _vsan_handles(collector, service) if vsan_active and paths & vsan_paths else {}

    def read_cluster(cluster):
        if cluster_paths & {"bp_cluster_config", "ha_heartbeat_observed_count", "ha_vmcp_issue_count"}:
            cfg = _cluster(cluster, cluster_paths)
        else:
            cfg = {"vsan_enabled": _bool(field(field(field(cluster, "configurationEx"), "vsanConfigInfo"), "enabled"))}
        if cluster_paths & vsan_paths:
            cfg.update(_vsan(collector, cluster, cfg, handles, cluster_paths, notes))
        if "bp_vcls_settings" in cluster_paths:
            drs = field(field(field(cluster, "configurationEx"), "drsConfig"), "enabled")
            _check_stop(collector)
            cfg.update(bestpractice_v2.vcls_state(content, cluster, version, _bool(drs)))
        return cfg

    cluster_props = {moid(c): _read_object(collector, objects, c, "ClusterComputeResource", read_cluster, notes)
                     for c in clusters}
    distributed_switches = {field(sw, "uuid") or field(field(sw, "config"), "uuid"): sw for sw in dvs}
    distributed_groups = defaultdict(list)
    for pg in groups:
        sw = field(field(pg, "config"), "distributedVirtualSwitch")
        key = field(sw, "uuid") or field(field(sw, "config"), "uuid")
        if key:
            distributed_groups[key].append(pg)
    if NETWORK in paths:
        usage, coverage, identities = _vm_port_usage(collector, vms, hosts, vim)
        mounts = standard_network.nfs_mounts_by_host(stores)
    else:
        usage, coverage, identities, mounts = {}, {}, {}, {}
    host_paths = plan.properties.get("HostSystem", set())
    host_option_keys = bestpractice_v2.requested_keys(host_paths, bestpractice_v2.HOST_OPTION)
    check_throttle = "bp_vsan_resync_throttle" in host_paths
    vm_option_keys = bestpractice_v2.requested_keys(paths, bestpractice_v2.VM_OPTION)
    clock = None
    if "host_clock_offset_seconds" in host_paths and callable(query := field(service, "CurrentTime")):
        clock = maintenance_sdk.sample_clock(query)

    collector._emit_progress(progress, "正在读取主机网络和存储配置", 42)

    def read_host(host):
        config = field(host, "config")
        parent = host_to_cluster.get(moid(host))
        result = {
            "cluster": name(parent) if parent is not None else None, "in_cluster": parent is not None,
            "connection_state": field(field(host, "runtime"), "connectionState"),
        }
        if result["connection_state"] != "connected" or config is None:
            _note(notes, name(host), "主机未连接或配置未返回，无法进行新鲜配置判断。")
            result["collection_status"] = "failed"
            return result
        host_version, _ = _version_pair(host)
        if host_version and not _supported_version(host_version):
            _note(notes, name(host), "该 ESXi 版本超出本规则包范围。")
            result["collection_status"] = "failed"
            return result
        options = (collector._host_advanced_options(host) or {}) if host_paths & {"bp_host_config","bp_host_core_dump"} else {}
        if "bp_host_config" in host_paths:
            result.update(_host_config(collector, host, config, options))
        if host_option_keys or check_throttle:
            keys = host_option_keys | ({bestpractice_v2.THROTTLE_KEY} if check_throttle else set())
            observed = bestpractice_v2.selected_options(field(config, "option"), keys)
            if host_option_keys:
                result["esxi_version"] = host_version
                result["host_hardening_options"] = ({key: value for key, value in observed.items() if key in host_option_keys}
                                                    if observed is not None else None)
            if check_throttle:
                enabled = cluster_props.get(moid(parent), {}).get("vsan_enabled") if parent is not None else False
                release = bestpractice_v2.release_tuple(host_version)
                result["vsan_throttle_applicable"] = (False if enabled is False or (release and release[0] < 7)
                                                       else True if enabled is True and release and release[0] in {7, 8} else None)
                result["vsan_resync_throttle"] = _number((observed or {}).get(bestpractice_v2.THROTTLE_KEY))
        if "bp_management_firewall" in host_paths:
            result["bp_management_firewall"] = bestpractice_v2.management_firewall(config)
        if "bp_host_core_dump" in host_paths:
            result["core_dump_configured"] = optional_read(collector._host_core_dump_configured, host, options)
        if "host_clock_offset_seconds" in host_paths:
            result["host_clock_offset_seconds"] = maintenance_sdk.host_clock_offset(host, clock)
        if "host_certificate_days_remaining" in host_paths:
            result.update(_host_certificate(collector, host, config, now))
        if "bp_host_storage" in host_paths:
            result["bp_luns"], result["storage_path_dead_count"] = _luns(config)
        if NETWORK in paths:
            net, messages = bestpractice_network.collect_network(
                collector, host, distributed_switches=distributed_switches, distributed_groups=distributed_groups,
                vm_ports=usage.get(moid(host), set()), nfs_mounts=mounts.get(moid(host), ()),
                inventory_complete=coverage.get(moid(host), False), all_flash=cluster_props.get(moid(parent), {}).get("vsan_all_flash"),
            )
            result[NETWORK] = net
            for message in messages:
                _note(notes, name(host), message)
        return result

    host_props = {}
    for host in hosts:
        host_props[moid(host)] = _read_object(collector, objects, host, "HostSystem", read_host, notes)
    if NETWORK in paths:
        _aggregate_network(cluster_members, cluster_props, host_props)

    collector._emit_progress(progress, "正在整理数据存储和虚拟机配置", 58)
    hosts_by_id = {moid(host): host for host in hosts}

    def read_store(store):
        result = _datastore(store) if paths & {"bp_storage", "bp_nfs_mounts"} else {}
        if "bp_nfs_mounts" in paths:
            result.update(bestpractice_v2.nfs_mount_facts(store, result.get("datastore_type"), hosts_by_id))
        return result

    for store in stores:
        _read_object(collector, objects, store, "Datastore", read_store, notes)

    def read_vm(vm):
        if not ("bp_vm_config" in paths or "bp_vm_periodic_sync" in paths or vm_option_keys):
            return {}
        config = field(vm, "config")
        role = identities[moid(vm)] if moid(vm) in identities else _vm_identity(vm, config, collector.host)
        result = (_vm(collector, vm, vim, now, role) if "bp_vm_config" in paths else
                  {"is_system_vm": role, "is_template": _bool(field(config, "template"))})
        if "bp_vm_periodic_sync" in paths:
            result["tools_periodic_sync"] = _bool(field(field(config, "tools"), "syncTimeWithHost"))
        if vm_option_keys and config is not None:
            host_ref = field(field(vm, "runtime"), "host")
            host = hosts_by_id.get(moid(host_ref), host_ref)
            result["esxi_version"] = _version_pair(host)[0]
            raw = _read(config, "extraConfig")
            result["vm_hardening_options"] = bestpractice_v2.selected_options([] if raw is None else raw, vm_option_keys)
        return result

    for vm in vms:
        _read_object(collector, objects, vm, "VirtualMachine", read_vm, notes)
    _check_stop(collector)
    return "degraded" if notes or collector._collection_warnings else "collected"
