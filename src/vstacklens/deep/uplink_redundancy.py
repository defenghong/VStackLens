"""Project the exact host and switch combinations whose uplinks were inspected."""
from __future__ import annotations

import re
from collections import defaultdict
from ipaddress import ip_address, ip_network

from vstacklens.deep.contracts import DeepOccurrence
from vstacklens.deep.host_preflight import field
from vstacklens.deep.kb_uplinks import uplink_names


_SERVICE_NAMES = {"management": "管理网络", "vsan": "vSAN 流量", "iscsi": "iSCSI 流量", "nfs": "NFS 流量"}
VMKERNEL_SERVICES = ("management", "vmotion", "vsan")
_VSAN_ROLES = {"vsan", "vsanwitness", "vsanexternal"}
_VMK = re.compile(r"(vmk[0-9]+)$", re.I)
_NFS_VMK = re.compile(r"\bvmk[0-9]+\b", re.I)


def _vmkernel_ports(network):
    groups = {}
    for portgroup in field(network, "portgroup") or ():
        spec = field(portgroup, "spec")
        name, switch = field(spec, "name"), field(spec, "vswitchName")
        if name and switch:
            groups[name] = switch if name not in groups or groups[name] == switch else None
    vnics = field(network, "vnic")
    ports = []
    for nic in vnics or ():
        port = field(field(nic, "spec"), "distributedVirtualPort")
        group = field(nic, "portgroup")
        distributed = field(port, "switchUuid")
        key = distributed or groups.get(group)
        device = str(field(nic, "device") or "").casefold()
        portgroup_key = f"{key}/{group}" if key and group and not distributed else None
        ports.append((device, str(key) if key else None, portgroup_key))
    return ports, isinstance(vnics, (list, tuple)) and all(key for _, key, _ in ports)


def switch_vmkernel_usage(network):
    ports, complete = _vmkernel_ports(network)
    return {key for _, key, _ in ports if key}, complete


def vmkernel_portgroup_keys(network):
    ports, complete = _vmkernel_ports(network)
    return sorted({portgroup for _, _, portgroup in ports if portgroup}) if complete else None


def _selected_services(bindings):
    services = {}
    for row in bindings or ():
        role = str(field(row, "nicType") or "").casefold()
        if role not in set(VMKERNEL_SERVICES) | _VSAN_ROLES:
            continue
        selected = field(row, "selectedVnic")
        candidates = {str(field(nic, "key")): field(nic, "device") for nic in field(row, "candidateVnic") or () if field(nic, "key")}
        devices = None
        if isinstance(selected, (list, tuple)):
            names = [candidates.get(str(key)) or str(key) for key in selected]
            matches = [_VMK.search(str(name)) for name in names]
            if all(matches):
                devices = sorted({match[0].casefold() for match in matches})
        services[role] = None if role in services and services[role] != devices else devices
    variants = [services.pop(role) for role in _VSAN_ROLES if role in services]
    if variants:
        selected = sorted({device for devices in variants if devices is not None for device in devices})
        services["vsan"] = selected if selected or None not in variants else None
    return services


def collect_vmkernel_bindings(host, config, *, resource_guard=None):
    services = _selected_services(field(field(config, "virtualNicManagerInfo"), "netConfig"))
    if any(services.get(role) is None for role in VMKERNEL_SERVICES) and not (resource_guard and resource_guard()):
        manager = field(field(host, "configManager"), "virtualNicManager")
        fallback = _selected_services(field(field(manager, "info"), "netConfig"))
        services.update({role: devices for role, devices in fallback.items() if services.get(role) is None})
    return services


def _route_device(network, endpoint):
    endpoint = str(endpoint or "").strip()
    address_text = endpoint.partition("]")[0][1:] if endpoint.startswith("[") else endpoint
    try:
        address = ip_address(address_text)
    except ValueError:
        try:
            address = ip_address(address_text.split(":")[0]) if address_text.count(":") == 1 else None
        except ValueError:
            return None
    if address is None:
        return None
    default = next((stack for stack in field(network, "netStackInstance") or ()
                    if field(stack, "key") == "defaultTcpipStack"), None)
    table = field(default, "routeTableConfig") or field(network, "routeTableInfo")
    matches = defaultdict(set)
    for row in field(table, "ipRoute" if address.version == 4 else "ipv6Route") or ():
        prefix = field(row, "prefixLength")
        if type(prefix) is not int:
            continue
        try:
            network_range = ip_network((field(row, "network"), prefix), strict=False)
        except (TypeError, ValueError):
            continue
        if address in network_range:
            matches[network_range.prefixlen].add(field(row, "deviceName"))
    devices = matches[max(matches)] if matches else set()
    if len(devices) == 1 and _VMK.fullmatch(str(device := next(iter(devices)) or "")):
        return device.casefold()
    return None


def collect_storage_bindings(host, config, *, resource_guard=None, diagnostics=None):
    """Use explicit bindings or a unique longest-prefix route in the default stack."""
    diagnostics = diagnostics if diagnostics is not None else []
    if resource_guard and resource_guard():
        diagnostics.append({"service": "存储", "status": "not_requested", "reason": "资源保护线触发，流量用途未能核实"})
        return {}
    mounts = field(field(config, "fileSystemVolume"), "mountInfo") or ()
    nfs = set()
    for row in mounts:
        volume = field(row, "volume")
        mount = field(row, "mountInfo")
        if str(field(volume, "type") or "").casefold() not in {"nfs", "nfs41"} or field(mount, "mounted") is False:
            continue
        binding = str(field(mount, "vmknicName") or "")
        devices = {match.casefold() for match in _NFS_VMK.findall(binding)} if field(mount, "vmknicActive") is True else set()
        basis = "HostMountInfo.vmknicName"
        if not devices:
            endpoints = field(volume, "remoteHostNames") or (field(volume, "remoteHost"),)
            devices = {_route_device(field(config, "network"), endpoint) for endpoint in endpoints}
            basis = "默认 TCP/IP 栈最长前缀唯一 VMkernel 路由"
        if not devices or None in devices:
            diagnostics.append({"service": "NFS", "status": "unverified", "reason": "没有显式绑定或唯一默认栈路由，NFS 流量用途未能核实"})
        nfs.update(devices - {None})
        if devices - {None}:
            diagnostics.append({"service": "NFS", "status": "available", "basis": basis, "vmkernel_devices": sorted(devices - {None})})

    iscsi = set()
    adapters = field(field(config, "storageDevice"), "hostBusAdapter") or ()
    query = field(field(field(host, "configManager"), "iscsiManager"), "QueryBoundVnics")
    for adapter in adapters:
        if not callable(query) or resource_guard and resource_guard():
            break
        device = field(adapter, "device")
        if not device or not (field(adapter, "isSoftwareBased") is True or field(adapter, "iScsiName")):
            continue
        try:
            bound = query(iScsiHbaName=device)
        except Exception:
            continue
        for port in bound or ():
            nic = str(field(port, "vnicDevice") or field(field(port, "vnic"), "device") or "")
            if _VMK.fullmatch(nic):
                iscsi.add(nic.casefold())
    return {"nfs": sorted(nfs), "iscsi": sorted(iscsi)}


def switch_service_bindings(network, bindings):
    by_vmk = defaultdict(set)
    for role in _SERVICE_NAMES:
        for device in bindings.get(role) or ():
            by_vmk[device].add(role)
    services = defaultdict(set)
    ports, _ = _vmkernel_ports(network)
    for device, switch, _ in ports:
        if switch and (roles := by_vmk.get(device)):
            services[switch].update(roles)
    return {key: sorted(value) for key, value in services.items()}


def vsan_network_keys(network, bindings):
    devices = set(bindings.get("vsan") or ())
    ports, _ = _vmkernel_ports(network)
    return sorted({key for device, switch, group in ports if device in devices for key in (device, switch, group) if key})


def distributed_names(dataset):
    names = {}
    for record in dataset.records:
        if record.metadata.get("rule_id") != "NET-DEEP-004" or not isinstance(record.value, dict):
            continue
        profiles = record.value.get("distributed_network_profiles") or {}
        for row in profiles.get("switches", ()):
            if row.get("uuid") and row.get("name"):
                names[str(row["uuid"]).casefold()] = str(row["name"])
    return names


def switch_name(switch, names):
    key = str(switch.get("key") or "")
    if switch.get("type") in {"vDS proxy", "vDS"}:
        return switch.get("name") or names.get(key.casefold()) or "分布式交换机（名称资料不足）"
    return switch.get("name") or key or "标准交换机（名称资料不足）"


def _legacy_vmkernel_usage(switch, signature, devices):
    key = switch.get("key")
    if switch.get("type") != "vSwitch" or key not in signature.get("vswitches", {}):
        return None
    groups = signature.get("portgroups")
    vmks = signature.get("vmkernel_nics")
    if not isinstance(groups, dict) or not isinstance(vmks, dict):
        return None
    ports_by_name = defaultdict(set)
    for port in groups:
        switch_key, _, name = port.partition("/")
        if name:
            ports_by_name[name].add(switch_key)
    if any(ports_by_name.get(name) == {key} for name in vmks):
        return True
    if isinstance(devices, dict) and devices and len(devices) == len(vmks) and all(len(ports_by_name.get(name, ())) == 1 for name in vmks):
        return False
    return None


def review_zero_uplinks(record, signature, devices):
    value = record.value
    rows = value.get("single_or_zero_uplink_switches") if isinstance(value, dict) else None
    if not isinstance(rows, list) or not any(row.get("uplink_count") == 0 for row in rows):
        return None
    selected, unwired, unknown = [], [], []
    for switch in rows:
        if switch.get("uplink_count") != 0:
            selected.append(switch)
            continue
        used = switch.get("vmkernel_in_use")
        basis = "采集时逐交换机关联的 VMkernel 接口"
        if switch.get("services"):
            used, basis = True, "采集时有明确的 VMkernel 服务绑定"
        elif type(used) is not bool:
            used = _legacy_vmkernel_usage(switch, signature, devices)
            basis = "已保存的端口组与 VMkernel 接口清单"
        if used is True:
            selected.append(switch)
        elif used is False:
            unwired.append({**switch, "reason": "未接线、未承载服务，不计入", "basis": basis})
        else:
            unknown.append({**switch, "reason": "VMkernel 服务绑定资料不足"})
    return selected, unwired, unknown


def redundancy_occurrences(finding, names):
    rows = []
    for evidence in finding.evidence:
        value = evidence.value_summary.get("value")
        if not isinstance(value, dict):
            continue
        for switch in value.get("single_or_zero_uplink_switches") or ():
            count = switch.get("uplink_count")
            if type(count) is not int or not 0 <= count < 2:
                continue
            uplinks = uplink_names(switch.get("uplinks"))
            detail = f"只有 {count} 条上联" if count else "配置 0 条上联"
            if count:
                detail += "（" + ("、".join(uplinks) if len(uplinks) == count else "上联名称资料不足") + "）"
            roles = [_SERVICE_NAMES[role] for role in switch.get("services") or () if role in _SERVICE_NAMES]
            if roles:
                prefix = "，承载" if roles[0] == "管理网络" else "，承载 "
                detail += prefix + "、".join(roles)
            if switch.get("usage_unknown"):
                detail += "，存储流量用途资料不足" if not switch.get("storage_binding_notes") else ""
            if switch.get("storage_binding_notes"):
                detail += "，" + "、".join(sorted({note["service"] for note in switch["storage_binding_notes"]})) + " 流量用途未能核实"
            rows.append(DeepOccurrence(
                entity=evidence.entity, host=evidence.entity, object_name=switch_name(switch, names),
                detail=detail, subobject_id=str(switch.get("key") or ""),
            ))
    return rows


def unknown_uplink_rows(dataset):
    names = distributed_names(dataset)
    rows = {}
    for record in dataset.records:
        if record.metadata.get("rule_id") != "NET-DEEP-003" or not isinstance(record.value, dict):
            continue
        for item in record.value.get("unknown_uplink_switches") or ():
            key = record.entity.stable_id, item.get("key")
            rows[key] = [f"{record.entity.display_ref} / {switch_name(item, names)}", "上联数量资料不足"]
    return list(rows.values())


def current_link_records(dataset):
    from vstacklens.deep.config_grades import _record

    states = {
        row.entity.stable_id: row for row in dataset.records
        if row.selector.get("inventory_kind") == "knowledge_host" and isinstance(row.value, dict)
    }
    for topology in dataset.records:
        if topology.metadata.get("rule_id") != "NET-DEEP-003" or not isinstance(topology.value, dict):
            continue
        snapshot = states.get(topology.entity.stable_id)
        link_state = (snapshot.value.get("vmnic_down") or {}) if snapshot and snapshot.dataset_id == topology.dataset_id else {}
        groups = defaultdict(list)
        switches = topology.value.get("uplink_switches") or ()
        complete = bool(switches)
        for switch in switches:
            uplinks = set(uplink_names(switch.get("uplinks")))
            if type(switch.get("uplink_count")) is not int or len(uplinks) != switch["uplink_count"]:
                complete = False
                continue
            for nic in uplinks:
                groups[nic].append((switch.get("name") or switch.get("key"), uplinks - {nic}))
        source = topology.model_copy(update={
            "record_id": topology.record_id + "-current-link",
            "selector": {"rule_id": "NET-DEEP-005"},
            "metadata": {**topology.metadata, "rule_id": "NET-DEEP-005"},
        })
        for nic, memberships in groups.items():
            if link_state.get(nic) is not True:
                continue
            limits = [
                (switch, sum(link_state.get(peer) is False for peer in peers), sum(type(link_state.get(peer)) is not bool for peer in peers))
                for switch, peers in memberships
            ]
            reduced = [row for row in limits if row[1] + row[2] <= 1]
            redundant = [row for row in limits if row[1] >= 2]
            supported = reduced or redundant
            priority = "P2" if reduced else "P3" if redundant else None
            unknown = not complete or any(missing for _, _, missing in limits)
            remaining = min((active for _, active, _ in supported), default=None)
            summary = (
                f"采集时物理上联链路断开，同组已确认至少 {remaining} 条上联在线。"
                if priority else "采集时物理上联链路断开，同组剩余可用上联数资料不足。"
            )
            if priority and unknown:
                summary += "部分上联状态资料不足。"
            row = _record(source, priority, item=nic, value={"nic": nic, "remaining_uplinks": remaining, "switch_link_states": limits},
                          summary=summary, complete=bool(priority) and not unknown)
            if snapshot and snapshot.raw_pointer:
                row.metadata["input_pointers"].append(snapshot.raw_pointer)
            yield row
        if not any(link_state.get(nic) is True for nic in groups):
            observed = complete and all(link_state.get(nic) is False for nic in groups)
            yield _record(source, value={"checked_uplinks": len(groups)}, complete=observed, applicable=bool(groups) or not complete)
