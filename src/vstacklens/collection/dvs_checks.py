"""Interpret vSphere Distributed Switch membership and stored health check results."""
from __future__ import annotations

from collections import defaultdict

from vstacklens.collection.maintenance_sdk import field, moid, name, sequence


MEMBER_PROBLEMS = {
    "disconnected": "成员主机已断开",
    "down": "主机交换机不可用",
    "outOfSync": "主机配置与交换机不同步",
    "warning": "主机交换机状态告警",
}
TEAMING_PROBLEMS = {"iphashMismatch", "nonIphashMismatch"}
TEAMING_OK = {"iphashMatch", "nonIphashMatch"}


def _ranges(values):
    values = sequence(values)
    if values is None:
        return None
    ranges = []
    for value in values:
        start, end = field(value, "start"), field(value, "end")
        if type(start) is not int or type(end) is not int or not 0 <= start <= end <= 4095:
            return None
        ranges.append((start, end))
    return ranges


def _vlan_spec(group, switch_config):
    cfg = field(group, "config")
    vlan = field(field(cfg, "defaultPortConfig"), "vlan")
    if vlan is None or field(vlan, "inherited") is True:
        vlan = field(field(switch_config, "defaultPortConfig"), "vlan")
    ids = field(vlan, "vlanId")
    return [(ids, ids)] if type(ids) is int and 0 <= ids <= 4095 else _ranges(ids)


def _related_portgroups(ranges, groups):
    if not ranges:
        return ""
    return "、".join(sorted({label for label, configured in groups if configured
                              and any(lo <= end and start <= hi for lo, hi in ranges for start, end in configured)}))


def _range_text(ranges):
    return "、".join(str(lo) if lo == hi else f"{lo}–{hi}" for lo, hi in ranges or ())


def _pnic_names(host_config):
    specs = sequence(field(field(host_config, "backing"), "pnicSpec")) or ()
    return {field(spec, "uplinkPortKey"): str(field(spec, "pnicDevice")) for spec in specs
            if field(spec, "uplinkPortKey") and field(spec, "pnicDevice")}


def _checks(config, dvs):
    states = {"vlan_mtu": None, "teaming": None}
    for item in sequence(field(config, "healthCheckConfig")) or ():
        if isinstance(item, dvs.VlanMtuHealthCheckConfig):
            states["vlan_mtu"] = field(item, "enable")
        elif isinstance(item, dvs.TeamingHealthCheckConfig):
            states["teaming"] = field(item, "enable")
    return states


def _health_results(member, config, groups, dvs, health, host_config):
    expected = set()
    if health["vlan_mtu"] is True:
        expected.update(("vlan", "mtu"))
    if health["teaming"] is True:
        expected.add("teaming")
    seen = defaultdict(set)
    bad_rows = []
    uplinks = _pnic_names(host_config)
    for result in sequence(field(member, "healthCheckResult")) or ():
        kind, problem, ranges = None, None, None
        if health["vlan_mtu"] is True and isinstance(result, dvs.VlanHealthCheckResult):
            ranges = _ranges(field(result, "untrunkedVlan"))
            if ranges is not None:
                kind = "vlan"
                problem = "物理交换机未放行 VLAN" if ranges else None
        elif health["vlan_mtu"] is True and isinstance(result, dvs.MtuHealthCheckResult):
            mismatch = field(result, "mtuMismatch")
            if isinstance(mismatch, bool):
                kind = "mtu"
                problem = "物理链路不支持配置的 MTU" if mismatch else None
                ranges = _ranges(field(result, "vlanNotSupportSwitchMtu"))
        elif health["teaming"] is True and isinstance(result, dvs.TeamingHealthCheckResult):
            status = field(result, "teamingStatus")
            if status in TEAMING_PROBLEMS or status in TEAMING_OK:
                kind = "teaming"
                problem = "网卡绑定策略与物理交换机不匹配" if status in TEAMING_PROBLEMS else None
        key = field(result, "uplinkPortKey")
        if kind:
            seen[kind].add(key)
        if problem:
            bad_rows.append({
                "problem": problem, "portgroups": _related_portgroups(ranges, groups), "vlans": _range_text(ranges),
                "switch_mtu": field(config, "maxMtu") if kind == "mtu" else None,
                "uplink": uplinks.get(key) or (f"上联端口 {key}" if key else ""),
            })
    complete = expected <= seen.keys() and all(isinstance(state, bool) for state in health.values())
    if health["vlan_mtu"] is True:
        complete &= bool(uplinks) and all(uplinks.keys() <= seen[kind] for kind in ("vlan", "mtu"))
    return bad_rows, complete


def distributed_switch_checks(switches, portgroups, vim):
    dvs = vim.dvs.VmwareDistributedVirtualSwitch
    groups_by_switch = defaultdict(list)
    for group in portgroups:
        switch = field(field(group, "config"), "distributedVirtualSwitch")
        groups_by_switch[moid(switch)].append(group)

    member_issues, health_issues = [], []
    member_complete = switches is not None
    health_complete = switches is not None
    health_active = False
    for switch in switches or ():
        config = field(switch, "config")
        expected = sequence(field(config, "host"))
        members = sequence(field(field(switch, "runtime"), "hostMemberRuntime"))
        host_configs = {moid(field(field(row, "config"), "host")): field(row, "config") for row in expected or ()}
        switch_name = name(switch)
        member_ids = {moid(field(row, "host")) for row in members or ()}
        covered = expected is not None and members is not None and "" not in host_configs and member_ids == set(host_configs)
        member_complete &= covered
        health = _checks(config, dvs)
        enabled = any(state is True for state in health.values())
        health_active |= enabled
        if not enabled and all(state is False for state in health.values()):
            health_known = True
        else:
            health_known = enabled and covered and bool(members) and all(isinstance(state, bool) for state in health.values())
        groups = [(name(group), _vlan_spec(group, config)) for group in groups_by_switch.get(moid(switch), ())]
        for member in members or ():
            host = field(member, "host")
            state = field(member, "status")
            identity = {"switch": switch_name, "host": name(host)}
            if state in MEMBER_PROBLEMS and identity["host"]:
                member_issues.append({**identity, "status": MEMBER_PROBLEMS[state]})
            elif state != "up" or not identity["host"]:
                member_complete = False
            if enabled and state == "up" and identity["host"]:
                rows, known = _health_results(member, config, groups, dvs, health, host_configs.get(moid(host)))
                health_issues.extend({**identity, **row} for row in rows)
                health_known &= known
            elif enabled:
                health_known = False
        health_complete &= health_known
    return {
        "dvs_member_issue_count": len(member_issues) if member_issues or member_complete else None,
        "dvs_member_issues": member_issues or None,
        "dvs_health_applicable": True if health_active else (False if health_complete else None),
        "dvs_health_issue_count": len(health_issues) if health_issues or (health_active and health_complete) else None,
        "dvs_health_issues": health_issues or None,
    }
