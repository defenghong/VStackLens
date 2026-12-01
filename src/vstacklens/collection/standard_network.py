"""Standard inspection of configured VMkernel networks and physical uplinks."""
from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address, ip_network
import re

from vstacklens.collection.dvs_checks import _vlan_spec
from vstacklens.collection.maintenance_sdk import field, moid, name, optional_read, sequence


_VMKNIC = re.compile(r"vmk[0-9]+", re.IGNORECASE)
_STORAGE_ROLES = {"vsan", "iscsi", "nfs"}
_ROLE_NAMES = {"management": "管理网络", "vsan": "vSAN 流量"}


def _switch_key(binding):
    kind = binding["type"]
    return kind, binding.get("uuid") or binding["name"]


def _uplinks_by_switch(bindings):
    groups = defaultdict(dict)
    for device, entries in bindings.items():
        for entry in entries:
            groups[_switch_key(entry)][device] = entry
    return groups


def _switch_inventory(network):
    switches = {}
    for kind, attr, id_attr in (("standard", "vswitch", "name"), ("distributed", "proxySwitch", "dvsUuid")):
        for switch in sequence(field(network, attr)) or ():
            if key := field(switch, id_attr):
                switches[kind, key] = switch
    return switches


def _vmkernel_switches(network):
    groups = defaultdict(list)
    for group in sequence(field(network, "portgroup")) or ():
        spec = field(group, "spec")
        if label := field(spec, "name"):
            groups[label].append(group)
    for vnic in sequence(field(network, "vnic")) or ():
        spec = field(vnic, "spec")
        port = field(spec, "distributedVirtualPort")
        if uuid := field(port, "switchUuid"):
            yield vnic, ("distributed", uuid), field(port, "portgroupKey"), None
            continue
        label = field(spec, "portgroup") or field(vnic, "portgroup")
        matches = groups.get(label, ())
        if len(matches) == 1 and (switch := field(field(matches[0], "spec"), "vswitchName")):
            yield vnic, ("standard", switch), label, matches[0]
        else:
            yield vnic, None, label, None


def _vmkernel_roles(config, *, preserve_kinds=False):
    selections = sequence(field(field(config, "virtualNicManagerInfo"), "netConfig"))
    complete = selections is not None
    roles = defaultdict(set)
    for row in selections or ():
        role = str(field(row, "nicType") or "").casefold()
        if not preserve_kinds and role in {"vsanwitness", "vsanexternal"}:
            role = "vsan"
        if not role:
            continue
        for selected in sequence(field(row, "selectedVnic")) or ():
            match = re.search(r"vmk[0-9]+$", str(field(selected, "device") or selected), re.IGNORECASE)
            if match:
                roles[match[0].casefold()].add(role)
            elif preserve_kinds:
                complete = False
    return roles, complete


def nfs_mounts_by_host(datastores):
    by_host = defaultdict(list)
    for store in datastores:
        kind = str(field(field(store, "summary"), "type") or "").casefold()
        if kind not in {"nfs", "nfs41"}:
            continue
        volume = field(field(store, "info"), "nas")
        for mount in sequence(field(store, "host")) or ():
            info = field(mount, "mountInfo")
            key = moid(field(mount, "key"))
            if key and field(info, "mounted") is not False:
                by_host[key].append((info, volume))
    return by_host


def _route_device(network, endpoint):
    endpoint = str(endpoint or "").strip()
    host = endpoint.partition("]")[0][1:] if endpoint.startswith("[") else endpoint
    try:
        address = ip_address(host)
    except ValueError:
        try:
            address = ip_address(host.split(":")[0]) if host.count(":") == 1 else None
        except ValueError:
            return None
    if address is None:
        return None
    default_stack = next((stack for stack in sequence(field(network, "netStackInstance")) or ()
                          if field(stack, "key") == "defaultTcpipStack"), None)
    table = field(default_stack, "routeTableConfig") or field(network, "routeTableInfo")
    routes = sequence(field(table, "ipRoute" if address.version == 4 else "ipv6Route")) or ()
    matches = defaultdict(set)
    for route in routes:
        try:
            prefix = ip_network((field(route, "network"), field(route, "prefixLength")), strict=False)
        except (TypeError, ValueError):
            continue
        if address in prefix:
            matches[prefix.prefixlen].add(field(route, "deviceName"))
    if matches:
        devices = matches[max(matches)]
        if len(devices) == 1:
            device = next(iter(devices))
            if _VMKNIC.fullmatch(str(device or "")):
                return device.casefold()
    return None


def _storage_roles(host, config, nfs_mounts, *, observe_binding=None):
    network = field(config, "network")
    roles = defaultdict(set)
    unread = set()
    for info, volume in nfs_mounts:
        bindings = str(field(info, "vmknicName") or "")
        devices = {token.casefold() for token in _VMKNIC.findall(bindings)}
        if not devices:
            endpoints = sequence(field(volume, "remoteHostNames")) or (field(volume, "remoteHost"),)
            devices = {_route_device(network, endpoint) for endpoint in endpoints}
        if None in devices or not devices:
            unread.add("NFS")
        for device in devices - {None}:
            roles[device].add("nfs")

    from pyVmomi import vim

    storage = field(config, "storageDevice")
    adapters = sequence(field(storage, "hostBusAdapter")) or ()
    iscsi = [adapter for adapter in adapters if isinstance(adapter, vim.host.InternetScsiHba)]
    if not iscsi:
        return roles, unread
    manager = field(field(host, "configManager"), "iscsiManager")
    query = field(manager, "QueryBoundVnics")
    topology = sequence(field(field(storage, "scsiTopology"), "adapter")) or ()
    for adapter in iscsi:
        device = field(adapter, "device")
        mode = field(adapter, "networkBindingSupport")
        if not device or (mode == "notsupported" and field(adapter, "isSoftwareBased") is not True):
            continue
        ports = sequence(optional_read(query, iScsiHbaName=device)) if callable(query) and mode != "notsupported" else None
        if observe_binding is not None:
            observe_binding(device, [] if mode == "notsupported" else ports)
        if ports:
            for port in ports:
                vnic = field(port, "vnicDevice") or field(field(port, "vnic"), "device")
                if _VMKNIC.fullmatch(str(vnic or "")):
                    roles[vnic.casefold()].add("iscsi")
                else:
                    unread.add("iSCSI")
            continue
        if mode == "required" or (ports is None and mode != "notsupported"):
            unread.add("iSCSI")
            continue
        for entry in topology:
            if field(entry, "adapter") not in {device, field(adapter, "key")}:
                continue
            for target in sequence(field(entry, "target")) or ():
                transport = field(target, "transport")
                for address in sequence(field(transport, "address")) or (None,):
                    if vnic := _route_device(network, address):
                        roles[vnic].add("iscsi")
                    else:
                        unread.add("iSCSI")
    return roles, unread


def service_uplink_checks(host, config, nfs_mounts, bindings):
    network = field(config, "network")
    roles, service_list_known = _vmkernel_roles(config)
    storage_roles, missing = _storage_roles(host, config, nfs_mounts)
    for device, extra in storage_roles.items():
        roles[device].update(extra)
    if not service_list_known:
        missing.add("管理网络和 vSAN 流量")
    relevant = _STORAGE_ROLES | {"management"}
    pending = {device for device, kinds in roles.items() if kinds & relevant}
    switch_roles = defaultdict(set)
    for vnic, key, _, _ in _vmkernel_switches(network):
        device = str(field(vnic, "device") or "").casefold()
        if key and device in pending:
            switch_roles[key].update(roles[device] & relevant)
            pending.discard(device)
    if pending:
        missing.add("部分 VMkernel 接口所属交换机")

    switches = _switch_inventory(network)
    uplinks = _uplinks_by_switch(bindings)
    checked = 0
    issues = []
    for key, kinds in sorted(switch_roles.items()):
        switch = switches.get(key)
        members = sorted(uplinks.get(key, {}))
        if sequence(field(switch, "pnic")) is None and len(members) < 2:
            missing.add("部分交换机的物理上联")
            continue
        checked += 1
        if len(members) < 2:
            labels = [_ROLE_NAMES[role] for role in ("management", "vsan") if role in kinds]
            if kinds & {"iscsi", "nfs"}:
                labels.append("存储流量")
            issues.append({"switch": field(switch, "dvsName") or field(switch, "name") or key[1],
                           "uplinks": members, "services": labels, "carries_storage": bool(kinds & _STORAGE_ROLES)})
    return {
        "service_uplink_issue_count": len(issues) if checked or (network is not None and not missing) else None,
        "service_uplink_storage_issue": any(row["carries_storage"] for row in issues),
        "service_uplink_issues": issues,
        "service_uplink_missing": sorted(missing),
    }


def _nic_order(order, active, standby, members, *, distributed):
    values = (sequence(field(order, active)), sequence(field(order, standby)))
    if any(value is None for value in values):
        return None
    if distributed and any(not row.get("uplink_name") for row in members.values()):
        return None
    return tuple(tuple(sorted(device for device, row in members.items()
                              if (row.get("uplink_name") if distributed else device) in value)) for value in values)


def _vmkernel_profiles(host, portgroups, standard_order, distributed_order, switch_bindings):
    config = field(host, "config")
    network = field(config, "network")
    roles, _ = _vmkernel_roles(config)
    switches = _switch_inventory(network)
    members = _uplinks_by_switch(switch_bindings(network))
    profiles = []
    for vnic, key, portgroup, group in _vmkernel_switches(network):
        if not key or not portgroup:
            continue
        spec = field(vnic, "spec")
        device = str(field(vnic, "device") or "")
        vsan = "vsan" in roles.get(device.casefold(), ())
        uplinks = members.get(key, {})
        if key[0] == "distributed":
            group = portgroups.get((key[1], portgroup))
            config = field(group, "config")
            switch = field(config, "distributedVirtualSwitch")
            vlan = _vlan_spec(group, field(switch, "config")) if group else None
            order = _nic_order(distributed_order(group), "activeUplinkPort", "standbyUplinkPort", uplinks,
                               distributed=True) if group else None
            scope = ("distributed", key[1], portgroup)
        else:
            vlan_id = field(field(group, "spec"), "vlanId")
            vlan = [(vlan_id, vlan_id)] if isinstance(vlan_id, int) and 0 <= vlan_id <= 4095 else None
            order = _nic_order(standard_order(group, network), "activeNic", "standbyNic", uplinks, distributed=False)
            scope = ("standard", portgroup)
        if sequence(field(switches.get(key), "pnic")) is None:
            order = None
        if pinned := field(spec, "pinnedPnic"):
            order = ((pinned,), ())
        mtu = field(spec, "mtu")
        values = {"mtu": mtu if isinstance(mtu, int) and mtu > 0 else None,
                  "vlan": tuple(sorted(vlan)) if vlan else None, "binding": order}
        profiles.append((scope, {"device": device, "network": name(group) or str(portgroup),
                                 "vsan": vsan, "values": values}))
    return profiles


def vmkernel_consistency(clusters, portgroups, standard_order, distributed_order, switch_bindings):
    results = {}
    missing = defaultdict(set)
    for cluster in clusters:
        grouped = defaultdict(list)
        for host in sequence(field(cluster, "host")) or ():
            identifier = moid(host)
            if not identifier or field(field(host, "runtime"), "connectionState") != "connected":
                continue
            profiles = _vmkernel_profiles(host, portgroups, standard_order, distributed_order, switch_bindings)
            counts = Counter(scope for scope, _ in profiles)
            for scope, profile in profiles:
                if counts[scope] == 1:
                    grouped[scope].append((identifier, name(host), profile))
        for peers in grouped.values():
            if len(peers) < 2:
                continue
            for dimension in ("mtu", "vlan", "binding"):
                known = [(key, host, row) for key, host, row in peers if row["values"][dimension] is not None]
                if len(known) < len(peers):
                    for key, _, row in peers:
                        missing[key].add(dimension)
                if len(known) < 2:
                    continue
                different = len({row["values"][dimension] for _, _, row in known}) > 1
                for key, _, row in known:
                    issues = results.setdefault(key, [])
                    if different:
                        issues.append({"network": row["network"], "dimension": dimension,
                                       "vsan": any(peer["vsan"] for _, _, peer in known),
                                       "observations": [{"host": host, "device": peer["device"],
                                                         "value": peer["values"][dimension]} for _, host, peer in known]})
    return {key: {"vmkernel_consistency_issue_count": len(rows), "vmkernel_consistency_issues": rows,
                  "vmkernel_consistency_missing": sorted(missing[key]),
                  "vmkernel_vsan_mismatch": any(row["vsan"] for row in rows)} for key, rows in results.items()}


def uplink_link_health(details, bindings):
    links = {item["device"]: item for item in details or ()}
    switches = _uplinks_by_switch(bindings)
    issues = []
    for item in details or ():
        if not item["is_in_use"] or item["link_state"] != "down":
            continue
        device = item["device"]
        for switch in bindings.get(device, ()):
            peers = [links.get(peer) for peer in switches[_switch_key(switch)] if peer != device]
            unknown = sum(peer is None or peer["link_state"] not in {"up", "down"} for peer in peers)
            remaining = sum(peer is not None and peer["link_state"] == "up" and peer["actual_speed_mb"] != 0 for peer in peers)
            issues.append({"device": device, "switch": switch["name"], "remaining": remaining,
                           "complete": unknown == 0, "redundancy_lost": remaining + unknown <= 1})
    return issues
