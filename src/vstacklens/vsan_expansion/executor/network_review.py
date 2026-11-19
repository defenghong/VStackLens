"""Review coordinated changes to existing network objects between steps."""
from copy import deepcopy

from ..model import Finding, Snapshot
from ..planning.planner import network_template, structural_network, template_vmks
from .fingerprints import network_changes, ordered_network, stable_value

NETWORK_CHANGE = "J-network-change"
SWITCH_FIELDS = ("mtu", "teaming")
PORTGROUP_FIELDS = ("vlan", "teaming")
VMK_FIELDS = ("vlan", "mtu", "mask", "gateway", "tcpip_stack")


def _profile(network):
    return stable_value(structural_network(ordered_network(network)))


def _object_names(row):
    return {key: row.get(key) for key in ("id", "name", "type", "version", "dvs_uuid") if row.get(key) is not None}


def _shape(profile):
    """Structure already configured by earlier steps must stay identifiable."""
    result = deepcopy(profile)
    for switch in result["switches"]:
        for field in SWITCH_FIELDS:
            switch.pop(field, None)
        for portgroup in switch["portgroups"]:
            for field in PORTGROUP_FIELDS:
                portgroup.pop(field, None)
        for uplink in switch["uplinks"]:
            uplink.pop("role", None)
    for vmk in result["vmks"]:
        for field in (*VMK_FIELDS, "subnet"):
            vmk.pop(field, None)
    return stable_value(result)


def _management_vmks(profile):
    return [vmk for vmk in profile["vmks"] if "management" in vmk.get("roles", [])]


def _copy_changed(target, old, current, fields):
    for field in fields:
        if old.get(field) != current.get(field):
            target[field] = deepcopy(current.get(field))


def _by_name(rows):
    return {row.get("name"): row for row in rows}


def _adjusted_plan(plan, old_template, new_template):
    changed = deepcopy(plan)
    network = changed.get("network", {})
    old_switches = _by_name(old_template["switches"])
    new_switches = _by_name(new_template["switches"])
    for switch in network.get("switches", []):
        name = switch.get("name")
        if name not in old_switches or name not in new_switches:
            continue
        old, current = old_switches[name], new_switches[name]
        _copy_changed(switch, old, current, SWITCH_FIELDS)
        old_groups, new_groups = _by_name(old.get("portgroups", [])), _by_name(current.get("portgroups", []))
        for group in switch.get("portgroups", []):
            name = group.get("name")
            if name in old_groups and name in new_groups:
                _copy_changed(group, old_groups[name], new_groups[name], PORTGROUP_FIELDS)
    old_vmks, new_vmks = (dict(template_vmks(t)) for t in (old_template, new_template))
    for service, vmk in network.get("vmks", {}).items():
        if service in old_vmks and service in new_vmks:
            _copy_changed(vmk, old_vmks[service], new_vmks[service], VMK_FIELDS)
    old_slots, new_slots = ({u["slot"]: u for u in t["uplinks"]} for t in (old_template, new_template))
    for uplink in network.get("uplinks", []):
        slot = uplink.get("slot")
        if slot in old_slots and slot in new_slots:
            _copy_changed(uplink, old_slots[slot], new_slots[slot], ("role",))
    return changed


def coordinated_plan(snapshot, before, peers, plan):
    """Return an updated proposal only for verified, uniform peer changes."""
    keys = [f"host.{peer}.network" for peer in peers]
    observed = [(before.get(key), snapshot.get(key)) for key in keys]
    if not observed:
        return None, ""
    old_profiles = [_profile(old) if isinstance(old, dict) else None for old, _ in observed]
    profiles = [_profile(new) if isinstance(new, dict) else None for _, new in observed]
    if old_profiles == profiles:
        return None, ""
    if any(profile is None for profile in profiles + old_profiles):
        return None, "没有读到全部现有节点的改前和当前网络，无法核实统一调整。"
    if any(profile != profiles[0] for profile in profiles[1:]):
        return None, "现有节点的网络配置仍有差异。"
    if any(_shape(old) != _shape(new) for old, new in zip(old_profiles, profiles)):
        return None, "交换机、端口组或 vmk 结构已改变，无法与已完成步骤逐项对应。"
    management = _management_vmks(profiles[0])
    if any(_management_vmks(old) != management for old in old_profiles):
        if _management_vmks(_profile(snapshot.get("new.network", {}))) != management:
            return None, "新主机管理网络与调整后的现有节点不一致。"

    # A same-named replacement is not evidence of the original object having
    # changed in place. Check IDs on each host wherever the collector has them.
    for old, current in [*observed, (before.get("new.network", {}), snapshot.get("new.network", {}))]:
        old_switches = _by_name(old.get("switches", []))
        for switch in current.get("switches", []):
            previous = old_switches.get(switch.get("name"))
            if previous and _object_names(previous) != _object_names(switch):
                return None, "交换机身份已改变，无法沿用已完成步骤的读回。"
    templates = []
    for source in (before, snapshot):
        view = Snapshot.from_dict(source.to_dict())
        view.put("cluster.host_ids", peers, "仅比较本次扩容前的现有节点")
        templates.append(network_template(view, plan.get("template_host", "")))
    return _adjusted_plan(plan, *templates), ""


def network_finding(snapshot, before, related, *, reason="", blocking=False):
    """Keep each observed object change once, with all related check codes."""
    changes = network_changes(before, snapshot)
    codes = list(dict.fromkeys(f.code for f in related))
    lines = [reason] if reason else []
    for row in changes:
        lines.append(f"{row['path']} {row['before']} → {row['after']}（涉及 {'、'.join(row['objects'])}）")
    if not changes:
        lines.extend(dict.fromkeys(f.current for f in related))
    if codes:
        lines.append("涉及检查 " + "、".join(codes))
    evidence = {
        "network.changes": {"status": "ok", "sources": ["执行记录与本次网络读回"], "value": changes},
        "network.checks": {"status": "ok", "sources": ["按已完成步骤逐项核查"],
                           "value": [{"code": f.code, "current": f.current} for f in related]},
    }
    return Finding(
        NETWORK_CHANGE, "网络读回不一致" if blocking else "全环境统一的网络调整",
        "block" if blocking else "confirm", "\n".join(lines),
        "现有节点一致，新主机已配置部分与这些值一致",
        "网络不一致会影响 vSAN 和 vMotion 连通",
        "核对并恢复一致的配置后再次读取。" if blocking else "核对改前和改后值，确认后按新值继续。",
        snapshot.origin.get("new_host", ""), evidence=evidence,
    )
