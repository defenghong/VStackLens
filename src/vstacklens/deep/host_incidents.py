"""Assign saved effects of a host outage to one dated incident."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from vstacklens.deep.collection_window import grading_exclusion
from vstacklens.deep.event_rules import matches_event
from vstacklens.deep.contracts import DeepEntity, DeepRelatedOccurrence
from vstacklens.deep.kb_rules import event_alias, event_id
from vstacklens.deep.kb_uplinks import link_transitions
from vstacklens.deep.log_signals import parse_signal_line


ANCHOR_RULES = {"KB-HOST-008", "KB-HOST-009"}
HOST_EFFECTS = {
    "KB-NET-005": "端口组上联全部断开", "KB-NET-006": "网卡因链路抖动被主机关闭", "KB-NET-007": "上联退出链路聚合",
    "KB-STO-003": "存储全部路径断开", "KB-STO-004": "存储设备永久丢失", "KB-STO-005": "主机失去数据存储访问",
    "KB-STO-006": "存储路径冗余下降", "KB-STO-007": "NFS 服务器连接中断", "KB-STO-009": "跨盘数据存储有成员盘离线",
    "KB-STO-010": "iSCSI 连接中断", "KB-STO-012": "存储路径复位",
    "STO-DEEP-001": "存储路径异常", "STO-DEEP-002": "数据存储访问异常",
}
HA_EFFECTS = {"KB-CL-001", "KB-CL-003", "CL-DEEP-002"}
PEER_HA = re.compile(r"unreachable|notallhostaddrspingable|isola|heartbeat|cannot reach|not pingable|不可达|隔离|心跳", re.I)
RESTORED = re.compile(r"\besx\.clear\.|\.recovered\b|\.reconnect\b|\.restored\b|\.exit\b", re.I)


@dataclass(slots=True)
class HostIncident:
    rule: str
    host: DeepEntity
    cluster: str | None
    stamp: datetime
    start: datetime
    end: datetime
    disconnected: datetime | None
    effects: list[tuple[str, str, object, tuple[str, ...], str]] = field(default_factory=list)

    @property
    def label(self):
        return f"归并到 {self.host.display_ref} {self.stamp.isoformat()} 的整体故障"


class HostIncidents:
    def __init__(self, context, anchors):
        self.inventory = context.inventory
        self.items = []
        self.by_host = defaultdict(list)
        self.by_cluster = defaultdict(list)
        self.groups = []
        for rule, row in anchors:
            if not row.host or not row.stamp:
                continue
            host = row.host.stable_id
            disconnect = max((stamp for stamp, _ in context.by_group.get(("host_disconnected", host), ())
                              if row.stamp - timedelta(hours=24) <= stamp <= row.stamp), default=None)
            start = disconnect - timedelta(minutes=5) if disconnect else row.stamp - timedelta(minutes=60)
            cluster = row.cluster.stable_id if row.cluster else self.inventory.host_clusters.get(host)
            incident = HostIncident(rule, row.host, cluster, row.stamp, start, row.stamp + timedelta(minutes=30), disconnect)
            self.items.append(incident)
            self.by_host[host].append(incident)
            if cluster:
                self.by_cluster[cluster].append(incident)

    def _cluster(self, row):
        return row.cluster.stable_id if row.cluster else self.inventory.host_clusters.get(row.host.stable_id) if row.host else None

    def _explicit_peer(self, row, incident):
        if not PEER_HA.search(f"{row.identifier} {row.text}"):
            return False
        if row.host and any(item.stable_id == incident.host.stable_id for item in row.host_references):
            return True
        name = incident.host.display_ref
        known = self.inventory.host(name)
        if not name or not known or known.stable_id != incident.host.stable_id:
            return False
        return bool(re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", row.text, re.I))

    def associate(self, rule, row, object_name=""):
        if not row.stamp or not any(item.start <= row.stamp <= item.end for item in self.items):
            return None
        host = row.host.stable_id if row.host else ""
        names = ()
        basis = "同主机、在故障窗口内"
        candidates = self.by_host.get(host, ())
        identifier = event_id(row.identifier)
        if rule == "KB-CL-002":
            candidates = self.by_cluster.get(self._cluster(row), ())
            basis = "同集群、在故障窗口内"
            title = "HA 重新开机" if identifier.endswith("vmrestartedbyhaevent") else "HA 启动故障切换"
            if row.target_entity and row.target_entity.type.removeprefix("vim.") == "VirtualMachine":
                names = (row.target_entity.display_ref,)
        elif rule in HA_EFFECTS:
            if rule == "CL-DEEP-002" and not re.search(r"\bha\b|das|fdm", f"{identifier} {row.text}", re.I):
                return None
            peers = [item for item in self.items if item.host.stable_id != host and self._explicit_peer(row, item)]
            candidates = peers or candidates
            basis = "主机自身 HA 事件或明确指向该主机"
            title = "HA 主机地址不可达" if "notallhostaddrspingable" in identifier else "HA 主机隔离或心跳异常"
            names = (row.host.display_ref,) if row.host else ()
        elif rule in {"KB-NET-004", "NET-DEEP-001"}:
            if not candidates:
                return None
            transitions = link_transitions(row)
            if not transitions:
                return None
            title = "物理网卡链路断开" if any(down for _, down in transitions) else "物理网卡链路恢复"
            names = tuple(nic for nic, _ in transitions)
        elif rule in {"KB-VC-003", "NET-DEEP-002"}:
            if identifier != "hostconnectionlostevent":
                return None
            title = "主机失联"
            names = (row.host.display_ref,) if row.host else ()
        elif rule in HOST_EFFECTS:
            title = HOST_EFFECTS[rule]
            if RESTORED.search(identifier) or (row.source.startswith("log:") and parse_signal_line(row.text).get("connection") == "recovery"):
                title = "存储路径或访问恢复" if rule.startswith(("KB-STO-", "STO-")) else "端口组上联恢复"
            names = (object_name,) if object_name else ()
        else:
            return None
        matches = [item for item in candidates if item.start <= row.stamp <= item.end]
        if len({item.host.stable_id for item in matches}) > 1:
            return None
        if not matches:
            return None
        incident = min(matches, key=lambda item: (abs(row.stamp - item.stamp), item.stamp, item.rule))
        incident.effects.append((rule, title, row, names, basis))
        return incident

    def _summaries(self, incident):
        categories = defaultdict(list)
        seen = set()
        for _, title, row, names, _ in incident.effects:
            key = row.source == "event", row.identity
            if row.identity is not None and key in seen:
                continue
            seen.add(key)
            categories[title].append((row, names))
        summaries = []
        for title, entries in categories.items():
            kept = []
            used = set()
            last = {}
            for row, names in sorted(entries, key=lambda entry: entry[0].stamp):
                host = row.host.stable_id if row.host else ""
                event = (row.source == "event", row.identity)
                if row.identity is not None and event in used:
                    continue
                used.add(event)
                key = host, row.target_entity.stable_id if title == "HA 重新开机" and row.target_entity else names, event_alias(row.identifier)
                if key in last and row.stamp - last[key] <= timedelta(seconds=5):
                    continue
                last[key] = row.stamp
                kept.append((row, names))
            objects = sorted({name for _, names in kept for name in names if name})
            vm_ids = {row.target_entity.stable_id for row, _ in kept if row.target_entity} if title == "HA 重新开机" else set()
            summaries.append(DeepRelatedOccurrence(
                title=title, host_name=incident.host.display_ref, count=len(kept),
                first_utc=kept[0][0].stamp.isoformat(), last_utc=kept[-1][0].stamp.isoformat(),
                object_names=objects, object_count=len(vm_ids) if vm_ids else None, anchor_utc=incident.stamp.isoformat(),
            ))
        return sorted(summaries, key=lambda row: (row.first_utc, row.title))

    def observations_for(self, rule, host):
        return [row for incident in self.by_host.get(host, ()) if incident.rule == rule for row in self._summaries(incident)]

    def diagnostic(self):
        return {
            "action": "analysis.host_incidents", "status": "ok",
            "incidents": [{
                "rule_id": item.rule, "host": item.host.display_ref, "anchor_utc": item.stamp.isoformat(),
                "start": item.start.isoformat(), "end": item.end.isoformat(),
                "disconnect_utc": item.disconnected.isoformat() if item.disconnected else None,
                "window_basis": "最近失联前 5 分钟" if item.disconnected else "锚点前 60 分钟",
                "effects": [row.model_dump(mode="json") for row in self._summaries(item)],
                "sources": self._source_groups(item),
            } for item in self.items],
            "original_groups": self.groups,
        }

    @staticmethod
    def _source_groups(incident):
        groups = defaultdict(list)
        for rule, title, row, names, basis in incident.effects:
            groups[rule, title, row.host.display_ref if row.host else "", names, basis].append(row)
        return [{
            "rule_id": rule, "title": title, "host": host, "objects": list(names), "count": len(rows),
            "basis": basis, "merged_into": incident.label, "samples": [row.proof() for row in rows[:3]],
        } for (rule, title, host, names, basis), rows in groups.items()]

    def claim_legacy(self, observations, event_samples, event_claims, log_claims, window, blocked):
        if not self.items:
            return
        events = {id(sample): sample for sample in event_samples}
        rules = ("CL-DEEP-002", "NET-DEEP-001", "NET-DEEP-002", "STO-DEEP-001", "STO-DEEP-002")
        for row in observations:
            if grading_exclusion(row.stamp, window) or blocked.get(id(row)) == "collector_activity":
                continue
            if not any(item.start <= row.stamp <= item.end for item in self.items):
                continue
            if row.source == "event":
                sample = events[row.identity]
                for rule in rules:
                    if row.identity in event_claims.get(rule, ()) or not matches_event(rule, sample):
                        continue
                    name = row.target_entity.display_ref if row.target_entity else row.name
                    if self.associate(rule, row, name):
                        event_claims[rule].add(row.identity)
            elif row.host and row.host.stable_id in self.by_host:
                if row.identity not in log_claims.get("NET-DEEP-001", ()) and self.associate("NET-DEEP-001", row):
                    log_claims["NET-DEEP-001"].add(row.identity)
                if row.identity not in log_claims.get("STO-DEEP-001", ()) and parse_signal_line(row.text).get("connection"):
                    if self.associate("STO-DEEP-001", row):
                        log_claims["STO-DEEP-001"].add(row.identity)
