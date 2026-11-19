"""Recover uplink availability from the saved switch topology and link transitions."""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import timedelta

from vstacklens.deep.collection_window import grading_exclusion
from vstacklens.deep.kb_rules import event_alias
from vstacklens.deep.log_signals import parse_signal_line


NIC = re.compile(r"\bvmnic\d+\b", re.I)
UPLINK_FACTS = {
    "uplinks_left", "vmnic_is_uplink", "vmnic_never_up", "host_wide_link_down",
    "current_redundancy_lost", "current_connectivity_down", "snapshot_link_down",
}


def uplink_names(values):
    return sorted({match[0].casefold() for value in values or () if (match := NIC.search(str(value)))})


def link_transitions(row):
    alias = event_alias(row.identifier)
    if alias in {"net.vmnic.linkstate.down", "net.vmnic.linkstate.up"}:
        names = sorted(set(NIC.findall(row.text.casefold())))
        return [(names[0], alias.endswith(".down"))] if len(names) == 1 else []
    if row.source.startswith("log:") and "link" in row.text.casefold():
        parsed = parse_signal_line(row.text)
        state = parsed.get("link_state")
        if state in {"up", "down"}:
            return [(nic, state == "down") for nic in parsed["interfaces"]]
    return []


class UplinkHistory:
    def __init__(self, inventory, observations, window):
        self.inventory = inventory
        self.states = defaultdict(list)
        self.downs = defaultdict(list)
        for row in observations:
            if row.host and not grading_exclusion(row.stamp, window):
                for nic, down in link_transitions(row):
                    self.states[row.host.stable_id, nic].append((row.stamp, down))
        for key, states in self.states.items():
            ordered = sorted(set(states))
            self.states[key] = ordered
            self.downs[key] = [stamp for index, (stamp, down) in enumerate(ordered) if down and (not index or not ordered[index - 1][1])]

    def _at(self, host, nic, when, *, before=False):
        states = self.states.get((host, nic), ())
        index = bisect_left(states, (when, False)) if before else bisect_right(states, (when, True))
        if index:
            stamp, down = states[index - 1]
            if index > 1 and states[index - 2] == (stamp, not down):
                return None
            return down
        return None

    def _wide(self, host, nic, when, configured, complete, snapshot):
        if not complete or nic not in configured or len(configured) < 2:
            return False
        span = timedelta(minutes=1)
        starts = set()
        for port in configured:
            dates = self.downs.get((host, port), ())
            starts.update(dates[bisect_left(dates, when - span):bisect_right(dates, when)])
        for start in sorted(starts):
            end = start + span
            dropped = set()
            for port in configured:
                dates = self.downs.get((host, port), ())
                if bisect_left(dates, start) < bisect_right(dates, end):
                    dropped.add(port)
            if nic not in dropped or len(dropped) < 2:
                continue
            for port in configured - dropped:
                prior = self._at(host, port, start, before=True)
                never_up = snapshot.get(port) is True and all(down for _, down in self.states.get((host, port), ()))
                if prior is not True and not (prior is None and never_up):
                    break
            else:
                return True
        return False

    def _remaining(self, host, nic, when, memberships, snapshot):
        if not memberships:
            return 1, "上联拓扑资料不足，按 1 处理"
        results = []
        for ports in memberships:
            peers = ports - {nic}
            historical = [self._at(host, port, when) for port in peers]
            current = [snapshot.get(port) for port in peers]
            if all(value is not None for value in historical):
                basis = "链路事件" if peers else "交换机仅有一条配置上联"
                results.append((historical.count(False), basis))
            elif all(value is not None for value in current):
                results.append((current.count(False), "采集时同组上联的链路状态"))
            else:
                results.append((1, "同组上联的链路状态资料不足，按 1 处理"))
        return min(results, key=lambda row: (row[0], "按 1 处理" in row[1]))

    def current_connectivity(self, row):
        if not row.host:
            return None
        host = row.host.stable_id
        switches, complete = self.inventory.host_switches.get(host, ([], False))
        snapshot = self.inventory.host_facts.get(host, {}).get("vmnic_down", {})
        named = [ports for name, ports in switches if name and re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", row.text, re.I)]
        groups = named or ([switches[0][1]] if complete and len(switches) == 1 else [])
        states = [all(snapshot.get(port) is True for port in ports) if ports and all(type(snapshot.get(port)) is bool for port in ports)
                  else False if any(snapshot.get(port) is False for port in ports) else None for ports in groups]
        if states and len(set(states)) == 1:
            return states[0]
        configured = {port for _, ports in switches for port in ports}
        return True if complete and configured and all(snapshot.get(port) is True for port in configured) else None

    def recent_link_down(self, host, nic, stamp, window):
        if not host or not nic or not stamp or not window:
            return False
        return any(window[0] <= other <= window[1] and abs((other - stamp).total_seconds()) <= 60
                   for other in self.downs.get((host.stable_id, nic.casefold()), ()))

    def describe(self, row, nic):
        if not row.host or not nic:
            return {"uplinks_left": 1, "basis": "网卡或主机资料不足，按 1 处理"}
        host = row.host.stable_id
        nic = nic.casefold()
        switches, complete = self.inventory.host_switches.get(host, ([], False))
        groups = [(name, set(ports)) for name, ports in switches]
        configured = set().union(*(ports for _, ports in groups))
        memberships = [(name, ports) for name, ports in groups if nic in ports]
        snapshot = self.inventory.host_facts.get(host, {}).get("vmnic_down", {})
        own_down = snapshot.get(nic)
        had_up = any(not down for _, down in self.states.get((host, nic), ()))
        down_event = row.stamp and (nic, True) in link_transitions(row)
        left, basis = self._remaining(host, nic, row.stamp, [ports for _, ports in memberships], snapshot) if down_event else (None, "")
        current = [(sum(snapshot.get(port) is False for port in ports - {nic}),
                    sum(type(snapshot.get(port)) is not bool for port in ports - {nic})) for _, ports in memberships]
        lost = True if any(up + unknown <= 1 for up, unknown in current) else False if current and all(up >= 2 for up, _ in current) else None
        return {
            "uplinks_left": left, "basis": basis,
            "vmnic_is_uplink": True if memberships else False if complete else None,
            "vmnic_never_up": False if had_up or own_down is False else own_down,
            "host_wide_link_down": bool(down_event and self._wide(host, nic, row.stamp, configured, complete, snapshot)),
            "switches": [name for name, _ in memberships], "snapshot_link_down": own_down,
            "has_link_up_evidence": had_up, "link_down_event": bool(down_event),
            "current_redundancy_lost": lost,
        }
