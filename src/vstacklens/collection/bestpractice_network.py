"""Project host network configuration and reusable best-practice evidence."""
from __future__ import annotations

from collections import defaultdict
from ipaddress import ip_address, ip_network
from itertools import combinations

from vstacklens.collection import standard_network
from vstacklens.collection.maintenance_sdk import field, moid, name, sequence

_SERVICE_NAMES = {
    "management": "management", "vmotion": "vmotion", "vsan": "vsan",
    "vsanwitness": "vsanWitness", "vsanexternal": "vsanExternal",
    "faulttolerancelogging": "faultToleranceLogging",
    "vsphereprovisioning": "vSphereProvisioning",
    "vspherereplication": "vSphereReplication",
    "vspherereplicationnfc": "vSphereReplicationNFC",
}
_VSAN_ROLES = {"vsan", "vsanwitness", "vsanexternal"}


def _first(*values):
    return next((value for value in values if value is not None), None)


def _flag(value):
    return value if isinstance(value, bool) else None


def _observe(known, hit):
    return True if hit else False if known else None


def _combine(values):
    values = list(values)
    return True if any(value is True for value in values) else None if None in values else False


def _policy_value(obj, key):
    if field(obj, "inherited") is True:
        return None
    value = field(obj, key)
    if field(value, "inherited") is True:
        return None
    return value if isinstance(value, (str, bool, int)) else field(value, "value")


def _security(policies):
    output = {}
    for label, attr in (("promiscuous", "allowPromiscuous"), ("mac_changes", "macChanges"),
                        ("forged_transmits", "forgedTransmits")):
        output[label] = _flag(_first(*(_policy_value(p, attr) for p in policies)))
    return output


def _nic_order(policies, attr, active, standby):
    for policy in policies:
        if field(policy, "inherited") is True:
            continue
        order = field(policy, attr)
        if order is None or field(order, "inherited") is True:
            continue
        a, s = sequence(field(order, active)), sequence(field(order, standby))
        if a is not None and s is not None:
            return list(a), list(s)
    return None


def _teaming(policies, members, distributed, named_slots=(), lag_groups=None):
    def value(key):
        return _first(*(_policy_value(p, key) for p in policies))

    order = _nic_order(policies, "uplinkPortOrder" if distributed else "nicOrder",
                       "activeUplinkPort" if distributed else "activeNic",
                       "standbyUplinkPort" if distributed else "standbyNic")
    active, standby = None, None
    if order is not None and members is not None:
        by_slot = defaultdict(list)
        lag_groups = lag_groups or {}
        for device, binding in members.items():
            slot = binding.get("uplink_name") if distributed else device
            if slot:
                by_slot[slot].append(device)
            for alias, port_keys in lag_groups.items():
                if binding.get("uplink_key") in port_keys:
                    by_slot[alias].append(device)
        intended = set(order[0] + order[1])
        # Empty physical membership is known on a configured switch. An
        # unresolved distributed slot or LAG is not proof of absent uplinks.
        unresolved = distributed and members and (
            any(not member.get("uplink_name") and
                not (intended <= lag_groups.keys() and member.get("uplink_key"))
                for member in members.values())
            or bool(intended - set(by_slot) - set(named_slots or ()) - lag_groups.keys())
        )
        if not unresolved:
            active = sorted({nic for slot in order[0] for nic in by_slot.get(slot, ())})
            standby = sorted({nic for slot in order[1] for nic in by_slot.get(slot, ())} - set(active))
    beacon = None
    for policy in policies:
        if field(policy, "inherited") is True:
            continue
        criteria = field(policy, "failureCriteria")
        check = _flag(_policy_value(criteria, "checkBeacon"))
        if check is not None:
            beacon = check
            break
    rolling = _flag(value("rollingOrder"))
    return {
        "policy": value("policy"),
        "active": active, "standby": standby,
        "notify_switches": _flag(value("notifySwitches")),
        "failback": None if rolling is None else not rolling,
        "failure_detection": None if beacon is None else "beacon" if beacon else "link",
    }


def _lag_ports(config):
    groups = sequence(field(config, "lacpGroupConfig")) or ()
    ports = {}
    for group in groups:
        label = field(group, "name")
        keys = sequence(field(group, "uplinkPortKey"))
        if label and keys and all(keys):
            ports[label] = set(keys)
    return ports


def _vlan(group_port, default_port):
    setting = field(group_port, "vlan")
    if setting is None or field(setting, "inherited") is True:
        setting = field(default_port, "vlan")
    if setting is None or field(setting, "inherited") is True:
        return None
    pvlan = field(setting, "pvlanId")
    tag = field(setting, "vlanId")
    if type(pvlan) is int:
        return {"type": "pvlan", "id": pvlan}
    if type(tag) is int:
        return {"type": "vlan", "id": tag}
    ranges = sequence(tag)
    if ranges is not None:
        pairs = [(field(row, "start"), field(row, "end")) for row in ranges]
        if all(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= 4095 for lo, hi in pairs):
            return {"type": "trunk", "ranges": [list(x) for x in sorted(pairs)]}
    return None


def _member_binding(collector, network):
    result = defaultdict(dict)
    for nic, entries in collector._physical_nic_switch_bindings(network).items():
        for row in entries:
            result[(row["type"], row.get("uuid") or row["name"])][nic] = row
    return result


def _speed(nic):
    speed = field(field(nic, "linkSpeed"), "speedMb")
    return speed if type(speed) is int and speed > 0 else None


def _physical_nic(nic, bindings):
    device = field(nic, "device")
    link = field(nic, "linkSpeed")
    # A present, null linkSpeed in a physical NIC record denotes no link.
    has_speed_field = hasattr(type(nic), "linkSpeed") or hasattr(nic, "linkSpeed")
    return {
        "device": device, "speed_mb": _speed(nic), "link": "up" if link else "down" if has_speed_field else None,
        "switch": "、".join(sorted({row["name"] for row in bindings})) or None,
        "driver": field(nic, "driver"), "driver_version": field(nic, "driverVersion"),
        "firmware": field(nic, "firmwareVersion"), "mac": field(nic, "mac"),
    }


def _team_counts(teaming):
    active, standby = teaming["active"], teaming["standby"]
    return {
        "active": active, "standby": standby,
        "active_count": None if active is None else len(active),
        "standby_count": None if standby is None else len(standby),
        "usable_count": None if active is None or standby is None else len(set(active + standby)),
        "notify_switches": teaming["notify_switches"], "policy": teaming["policy"],
        "failure_detection": teaming["failure_detection"],
    }


def _bindings_for_portgroup(stack, group_id, configs):
    try:
        return configs[(stack, group_id)]
    except KeyError:
        return None


def _service_state(config, host, mounts):
    roles, services_known = standard_network._vmkernel_roles(config, preserve_kinds=True)
    binding_ports = {}
    storage_roles, unread = standard_network._storage_roles(
        host, config, mounts, observe_binding=lambda adapter, ports: binding_ports.__setitem__(adapter, ports),
    )
    adapters = sequence(field(field(config, "storageDevice"), "hostBusAdapter"))
    binding_known = adapters is not None and all(value is not None for value in binding_ports.values()) and "iSCSI" not in unread
    bound = defaultdict(list)
    binding_complete = binding_known
    for adapter, ports in binding_ports.items():
        for port in ports or ():
            device = field(port, "vnicDevice") or field(field(port, "vnic"), "device")
            if not device:
                binding_complete = False
            else:
                bound[str(device).casefold()].append(adapter)
    return roles, services_known, storage_roles, not unread and adapters is not None, bound, binding_complete, unread


def _ip_and_mtu(vnic, vmk_key, port, network, stacks):
    spec = field(vnic, "spec")
    address = field(spec, "ip")
    stack = field(spec, "netStackInstanceKey")
    route = field(stacks.get(stack), "ipRouteConfig")
    if route is None and stack == "defaultTcpipStack":
        route = field(network, "ipRouteConfig")
    ipv6 = field(address, "ipV6Config")
    addresses = sequence(field(ipv6, "ipV6Address"))
    v6 = _first(_flag(field(ipv6, "enabled")), _flag(field(stacks.get(stack), "ipV6Enabled")),
                _flag(field(network, "ipV6Enabled")),
                True if addresses else None)
    return {
        "device": vmk_key, "label": vmk_key,
        "portgroup": port["name"] if port else field(vnic, "portgroup") or field(spec, "portgroup"),
        "switch": port["switch"] if port else None,
        "ip": field(address, "ipAddress"), "netmask": field(address, "subnetMask"),
        "gateway": field(route, "defaultGateway"), "mtu": field(spec, "mtu"), "netstack": stack,
        "dhcp": _flag(field(address, "dhcp")), "ipv6_enabled": v6,
        "ipv6_addresses": None if addresses is None else [
            {"ip": field(item, "ipAddress"), "prefix": field(item, "prefixLength")} for item in addresses],
        "switch_mtu": port["switch_mtu"] if port else None,
        "vlan": port["vlan"] if port else None,
    }


def _subnets(row):
    values = []
    if row["ip"]:
        values.append((row["ip"], row["netmask"]))
    values.extend((addr["ip"], addr["prefix"]) for addr in row.get("ipv6_addresses") or [] if addr["ip"])
    networks = set()
    for ip, mask in values:
        try:
            address = ip_address(ip)
            if address.is_link_local:
                continue
            networks.add(ip_network((address, mask), strict=False))
        except (TypeError, ValueError):
            return None
    return networks or None


def _subnet_pairs(vmks):
    result = []
    for a, b in combinations(vmks, 2):
        stack_a, stack_b = a["netstack"], b["netstack"]
        if stack_a is not None and stack_b is not None and stack_a != stack_b:
            continue
        sub_a, sub_b = _subnets(a), _subnets(b)
        common = None if None in (stack_a, stack_b, sub_a, sub_b) else sub_a & sub_b
        ra, rb = a["role_group"], b["role_group"]
        bound = (a["iscsi_bound"], b["iscsi_bound"])
        result.append({
            "label": a["device"]+" / "+b["device"], "netstack": stack_a if stack_a == stack_b else None,
            "same_subnet": None if common is None else bool(common),
            "subnet": None if common is None else sorted(map(str, common)),
            "distinct_roles": None if ra is None or rb is None else bool(ra and rb and ra != rb),
            "role_pair": [ra, rb],
            "both_iscsi_bound": False if False in bound else None if None in bound else True,
        })
    return result


def _port_row(label, switch, vlan, teaming, security, nlb=None):
    return {
        "name": label, "label": f"{switch['name']} / {label}", "switch": switch["name"],
        "switch_mtu": switch["mtu"], "type": switch["type"], "vlan": vlan, "teaming": teaming,
        "security": security, **security, **_team_counts(teaming), "uplink_count": switch["uplink_count"],
        "nlb_unicast": _flag(nlb),
    }


def _switch_record(kind, key, pnic_members, pnic_facts, name_zh, mtu, teaming, **details):
    devices = None if pnic_members is None else sorted(pnic_members)
    speeds = None if devices is None else [pnic_facts.get(d, {}).get("speed_mb") for d in devices]
    known_speeds = {speed for speed in speeds or () if speed is not None}
    consistent = False if len(known_speeds) > 1 else (True if speeds and None not in speeds else None)
    return {
        "name": name_zh or key, "label": name_zh or key, "type": kind, "mtu": mtu,
        "uplinks": devices, "uplink_count": None if devices is None else len(devices),
        "speeds_mb": speeds, "speed_consistent": consistent,
        "teaming": teaming, **_team_counts(teaming), **details,
    }


def collect_network(collector, host, *, distributed_switches, distributed_groups, vm_ports, nfs_mounts,
                    inventory_complete, all_flash):
    config = field(host, "config")
    network = field(config, "network")
    if network is None:
        return None, ["未取得主机网络配置。"]
    messages = []
    bindings = _member_binding(collector, network)
    nic_list = sequence(field(network, "pnic"))
    pnics = None if nic_list is None else [
        _physical_nic(nic, [row for mapping in bindings.values()
                            if (row := mapping.get(field(nic, "device"))) is not None])
        for nic in nic_list]
    pnic_facts = {row["device"]: row for row in pnics or ()}
    if pnics is None:
        messages.append("物理网卡资料不足。")
    elif any(not row["driver_version"] or not row["firmware"] for row in pnics):
        messages.append("部分物理网卡的驱动版本或固件版本未由接口返回。")

    switches, port_map = {}, {}
    switch_objs = standard_network._switch_inventory(network)
    for (kind, key), obj in switch_objs.items():
        members = bindings.get((kind, key), {}) if sequence(field(obj, "pnic")) is not None else None
        if kind == "standard":
            spec = field(obj, "spec")
            policy = field(spec, "policy")
            teaming = _teaming([field(policy, "nicTeaming")], members, False)
            switches[kind,key] = _switch_record(
                kind, key, members, pnic_facts, field(obj, "name"), _first(field(obj,"mtu"),field(spec,"mtu")),
                teaming, version=None, max_mtu=None, lacp_enabled=None,
                security=_security([field(policy, "security")]),
            )
        else:
            dvs = distributed_switches.get(key)
            cfg = field(dvs, "config")
            policy = field(cfg, "defaultPortConfig")
            slots = sequence(field(field(cfg, "uplinkPortPolicy"), "uplinkPortName"))
            teaming = _teaming([field(policy, "uplinkTeamingPolicy")], members, True, slots, _lag_ports(cfg))
            lag = sequence(field(cfg, "lacpGroupConfig"))
            legacy_lacp = _flag(_policy_value(field(policy, "lacpPolicy"), "enable"))
            lacp = True if lag else legacy_lacp if legacy_lacp is not None else False if lag == [] else None
            mtu = field(cfg, "maxMtu")
            switches[kind,key] = _switch_record(
                kind,key,members,pnic_facts,field(cfg,"name") or field(obj,"dvsName"),mtu,teaming,
                version=field(field(cfg,"productInfo"),"version"),max_mtu=mtu,lacp_enabled=lacp,
                configured_uplink_count=len(slots) if slots is not None else None,
                security=_security([field(policy,"securityPolicy")]),
            )

    standard_groups = sequence(field(network, "portgroup"))
    for group in standard_groups or ():
        spec = field(group, "spec")
        key = ("standard", field(spec, "vswitchName"))
        label = field(spec, "name")
        if key not in switches or not label:
            messages.append("部分标准端口组无法匹配到交换机。")
            continue
        sw = switches[key]
        switch_policy = field(field(switch_objs[key], "spec"), "policy")
        policies = [field(group,"computedPolicy"),field(spec,"policy"),switch_policy]
        members = bindings.get(key,{}) if sw["uplinks"] is not None else None
        team = _teaming([field(policy,"nicTeaming") for policy in policies],members,False)
        vlan_id = field(spec, "vlanId")
        vlan = {"type":"vlan","id":vlan_id} if type(vlan_id) is int else None
        port_map[key,label] = _port_row(label,sw,vlan,team,_security([field(p,"security") for p in policies]), field(spec,"nlbUnicast"))

    for key, groups in distributed_groups.items():
        switch_key = "distributed", key
        if switch_key not in switches:
            continue
        sw = switches[switch_key]
        cfg = field(distributed_switches.get(key),"config")
        default = field(cfg,"defaultPortConfig")
        uplink_groups = {moid(g) for g in sequence(field(cfg,"uplinkPortgroup")) or ()}
        slots = sequence(field(field(cfg,"uplinkPortPolicy"),"uplinkPortName"))
        for group in groups:
            gcfg = field(group,"config")
            if moid(group) in uplink_groups or field(gcfg,"uplink") is True:
                continue
            group_id = field(group,"key") or field(gcfg,"key")
            label = field(gcfg,"name") or name(group)
            if not group_id:
                messages.append("部分分布式端口组的标识未采集到。")
                continue
            policy = field(gcfg,"defaultPortConfig")
            policies = [policy,default]
            members = bindings.get(switch_key,{}) if sw["uplinks"] is not None else None
            teaming = _teaming([field(p, "uplinkTeamingPolicy") for p in policies], members, True, slots, _lag_ports(cfg))
            port_map[switch_key,group_id] = _port_row(
                label,sw,_vlan(policy,default),teaming,_security([field(p,"securityPolicy") for p in policies]),field(gcfg,"nlbUnicast"),
            )

    roles, known, storage, storage_known, bound, binding_known, unread = _service_state(config, host, nfs_mounts)
    if unread:
        messages.append("部分存储路径无法映射到 VMkernel："+"、".join(sorted(unread))+"。")
    vmks = []
    stack_list = sequence(field(network,"netStackInstance")) or []
    stacks = {field(row,"key"): row for row in stack_list}
    vmk_list = sequence(field(network,"vnic"))
    ports_by_vmk = defaultdict(list)
    unmapped_roles = set()
    for vnic, switch_key, group_id, _ in standard_network._vmkernel_switches(network):
        device = field(vnic,"device")
        if not device:
            messages.append("部分 VMkernel 设备标识未采集到。")
            continue
        d = str(device).casefold()
        port = _bindings_for_portgroup(switch_key,group_id,port_map)
        v = _ip_and_mtu(vnic,device,port,network,stacks)
        observed = roles.get(d,set())
        store = storage.get(d,set())
        role_group = set(observed).intersection({"management","vmotion","faulttolerancelogging","vsan"})
        if observed & _VSAN_ROLES:
            role_group.add("vsan")
        if store:
            role_group.add("storage")
        v.update(
            services=sorted(_SERVICE_NAMES.get(x,x) for x in observed) if known or observed else None,
            management=_observe(known,"management" in observed), vmotion=_observe(known,"vmotion" in observed),
            vsan=_observe(known,bool(observed & _VSAN_ROLES)), vsan_data=_observe(known,"vsan" in observed),
            storage=_observe(storage_known,bool(store)), storage_roles=sorted(store) if storage_known or store else None,
            iscsi_bound=_observe(binding_known,d in bound),
            iscsi_adapters=sorted(set(bound.get(d,[]))) if binding_known or d in bound else None,
            role_group=sorted(role_group) if known and storage_known else None,
        )
        v.update({k:(port[k] if port else None) for k in ("active","standby","active_count","standby_count","usable_count")})
        if (pinned := field(field(vnic,"spec"),"pinnedPnic")) and port and port["switch"]:
            owner = switches.get(switch_key)
            devices = owner.get("uplinks") if owner else None
            is_present = pinned in devices if devices is not None else None
            v.update(active=[pinned] if is_present else [] if is_present is not None else None, standby=[],
                     active_count=None if is_present is None else int(is_present),standby_count=0,
                     usable_count=None if is_present is None else int(is_present))
        if port is None:
            messages.append(f"{device} 的端口组或交换机未能确认。")
            unmapped_roles.update(key for key in ("management","vmotion","vsan","storage") if v[key] is not False)
        else:
            ports_by_vmk[(switch_key,group_id)].append(v)
        vmks.append(v)
    for key, row in port_map.items():
        users = ports_by_vmk[key]
        for role in ("management","vmotion","vsan","storage"):
            observed_role = _combine(u[role] for u in users)
            row[role] = None if observed_role is False and (vmk_list is None or role in unmapped_roles) else observed_role
        binding_flags = [u["iscsi_bound"] for u in users if u["storage"] is not False]
        # Evaluate the bound vmk separately. Any known NFS or unbound iSCSI
        # on this port group still requires the regular storage redundancy.
        row["iscsi_bound"] = (
            False if False in binding_flags else None if None in binding_flags or row["storage"] is None else bool(binding_flags)
        )
        row["vm_traffic"] = _observe(inventory_complete,key in vm_ports)

    uplinks = []
    unknown_teaming = any(row["active"] is None for row in port_map.values())
    for nic in pnics or ():
        relevant = [port for port in port_map.values() if nic["device"] in (port["active"] or [])+(port["standby"] or [])]
        attached = bool(nic["switch"])
        state = _observe(not (unknown_teaming and attached), bool(relevant))
        uplinks.append({**nic,"label":nic["device"],"in_use":state,"all_flash":all_flash,
                        "vsan":_combine(port["vsan"] for port in relevant) if relevant else None if state is None else False})
    if standard_groups is None or vmk_list is None or sequence(field(network, "proxySwitch")) is None:
        messages.append("部分交换机、端口组或 VMkernel 清单未返回。")
    if any(row["type"] == "distributed" and row["mtu"] is None for row in switches.values()):
        messages.append("部分分布式交换机配置未采集到。")
    if vmk_list is None:
        vmks = None
    elif unmapped_roles:
        # Preserve the rule's unknown state when a relevant vmk has no
        # identifiable port group, even if other port groups passed.
        port_map[("unknown","unknown"),"unknown"] = {
            "label":"无法匹配的 VMkernel 网络",
            **{role:None if role in unmapped_roles else False for role in ("management","vmotion","vsan","storage")},
            "vm_traffic":False,"iscsi_bound":None,
        }
    management_switches = {
        switch_key for (switch_key, _), users in ports_by_vmk.items()
        if any(user["management"] is True for user in users)
    }
    alternate = True if len(management_switches) >= 2 else (
        None if vmks is None or "management" in unmapped_roles
        or any(user["management"] is None for user in vmks) else False
    )
    all_ports = list(port_map.values())
    for port in all_ports:
        port["separate_management_switches"] = alternate
    switches_list = list(switches.values())
    teaming_rows = switches_list + all_ports
    return {
        "pnics": pnics, "switches": switches_list,
        "ports": None if standard_groups is None else all_ports,
        "vmks": vmks,
        "uplinks": None if pnics is None else uplinks,
        "subnet_pairs": None if vmks is None else _subnet_pairs(vmks),
        "standard_teaming": [row for row in teaming_rows if row.get("type") == "standard"],
        "teaming_rows": teaming_rows,
    },list(dict.fromkeys(messages))
