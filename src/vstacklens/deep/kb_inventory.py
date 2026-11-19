"""Collect and index the read-only inventory facts used by Deep knowledge rules."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import UTC, datetime

from vstacklens.deep.collection_window import instant
from vstacklens.deep.contracts import DatasetRecord, DeepEntity, DeepSource, DeepWindow
from vstacklens.deep.host_preflight import field
from vstacklens.deep.storage_scope import identifiers


_MISSING = object()
_UNAVAILABLE_PATHS = {"dead", "off", "disabled", "error", "lost", "unavailable"}
_USABLE_PATHS = {"active", "standby", "activeunoptimized"}
_HA_NORMAL = {"master", "connectedtomaster"}
_HA_FAULT = {"hostdown", "fdmunreachable", "networkisolated", "networkpartitionedfrommaster", "initializationerror", "uninitializationerror", "retry"}


def _dead_paths(states):
    if not states:
        return None
    if "dead" in states or all(state in _UNAVAILABLE_PATHS for state in states):
        return True
    return False if all(state in _USABLE_PATHS | _UNAVAILABLE_PATHS for state in states) else None


def _device_aliases(device) -> set[str]:
    return identifiers(device) | {
        str(value).casefold() for name in ("key", "deviceName", "canonicalName", "uuid")
        if (value := field(device, name))
    }


def _all_paths_dead(states):
    if any(state in _USABLE_PATHS for state in states):
        return False
    return True if states and all(state in _UNAVAILABLE_PATHS for state in states) else None


def read_host_facts(host) -> dict:
    config, runtime = field(host, "config"), field(host, "runtime")
    storage = field(config, "storageDevice")
    lun_inventory = field(storage, "scsiLun")
    path_lists = field(field(storage, "multipathInfo"), "lun")
    by_device = {}
    for lun in path_lists or []:
        paths = field(lun, "path")
        if paths is not None:
            states = [str(field(path, "pathState", "")).casefold() for path in paths]
            for alias in _device_aliases(lun) | _device_aliases(field(lun, "lun")):
                by_device[alias] = {"path_dead_now": _dead_paths(states), "all_paths_dead": _all_paths_dead(states)}
    vsan = field(config, "vsanHostConfig")
    vsan_disks = set()
    for mapping in field(field(vsan, "storageInfo"), "diskMapping", []) or []:
        for device in [field(mapping, "ssd"), *(field(mapping, "nonSsd", []) or [])]:
            vsan_disks.update(_device_aliases(device))
    devices = []
    for device in lun_inventory or []:
        aliases = sorted(_device_aliases(device))
        if not aliases:
            continue
        ssd = field(device, "ssd")
        vsan_member = any(alias in vsan_disks for alias in aliases)
        devices.append({
            "aliases": aliases, "media_ssd": ssd if isinstance(ssd, bool) else None,
            "device_is_vsan": True if vsan_member else False if field(vsan, "enabled") is False else None,
            **next((by_device[alias] for alias in aliases if alias in by_device), {}),
        })
    nic_roles = defaultdict(list)
    vsan_bindings = []
    for binding in field(field(config, "virtualNicManagerInfo"), "netConfig", []) or []:
        service = str(field(binding, "nicType", "")).casefold()
        selected = field(binding, "selectedVnic")
        if service == "vsan" and isinstance(selected, (list, tuple)):
            vsan_bindings.append(bool(selected))
        for key in selected or []:
            nic_roles[str(key).casefold()].append(service)
    network = field(config, "network")
    vmkernel = {}
    for nic in field(network, "vnic", []) or []:
        name = str(field(nic, "device", "")).casefold()
        key = str(field(nic, "key", "")).casefold()
        if name:
            vmkernel[name] = sorted(set(nic_roles[key] + nic_roles[name]))
    boot = field(runtime, "bootTime")
    vmnic_down = {}
    for nic in field(network, "pnic", []) or []:
        name = str(field(nic, "device", "") or "").casefold()
        speed = field(nic, "linkSpeed", _MISSING)
        if name and speed is not _MISSING:
            vmnic_down[name] = speed is None
    return {
        "version": str(field(field(config, "product"), "version", "") or ""),
        "boot_time": boot.astimezone(UTC).isoformat() if isinstance(boot, datetime) and boot.tzinfo else None,
        "maintenance": field(runtime, "inMaintenanceMode"),
        "devices": devices, "scsi_inventory_available": lun_inventory is not None, "vmkernel": vmkernel,
        "connection_state": field(runtime, "connectionState"),
        "das_host_state": field(field(runtime, "dasHostState"), "state"),
        "vmnic_down": vmnic_down,
        "vsan_vmk_missing": not any(vsan_bindings) if vsan_bindings else None,
    }


def _inventory_record(entity, dataset_id, collected_at, inventory_kind, api, value):
    key = hashlib.sha256(entity.stable_id.encode()).hexdigest()[:16]
    record_id = f"knowledge-inventory-{key}"
    return DatasetRecord(
        record_id=record_id, dataset_id=dataset_id, kind="inventory", entity=entity,
        collected_at_utc=collected_at, source=DeepSource(api=api, collected_at_utc=collected_at),
        selector={"inventory_kind": inventory_kind}, value=value,
        window=DeepWindow(start=collected_at, end=collected_at, sample_count=1),
        raw_pointer=f"inventory/inventory.ndjson#{record_id}",
    )


def collect_host_facts(owner, hosts, dataset_id, collected_at, stop, *, clusters=()):
    records = []
    host_ids = {}
    for host in owner._track_objects("knowledge.inventory", hosts):
        if stop():
            break
        data = read_host_facts(host)
        entity = owner._entity(host, "HostSystem")
        if moid := field(host, "_moId"):
            host_ids[str(moid)] = entity.stable_id
        records.append(_inventory_record(entity, dataset_id, collected_at, "knowledge_host", "HostSystem.config/runtime", data))
    for cluster in clusters:
        if stop():
            break
        entity = owner._entity(cluster, "ClusterComputeResource")
        status = field(field(cluster, "summary"), "vcsHealthStatus")
        facts = {"vcls_health": status, **_ha_cluster_facts(cluster, host_ids)}
        records.append(_inventory_record(entity, dataset_id, collected_at, "knowledge_cluster", "ClusterComputeResource.summary/configIssue", facts))
    return records


def _ha_cluster_facts(cluster, host_ids):
    from vstacklens.deep.event_rules import event_types, matches_event

    configuration = field(cluster, "configurationEx") or field(cluster, "configuration")
    issues = field(cluster, "configIssue")
    entries = []
    for issue in issues or ():
        types = sorted(event_types(issue) - {""})
        if not any(".ha." in item or ".das." in item for item in types) and not matches_event("CL-DEEP-002", issue):
            continue
        argument = field(issue, "host")
        reference = field(argument, "host") or argument
        moid = str(field(reference, "_moId", "") or "")
        name = str(field(argument, "name", "") or "")
        entries.append({"event_types": types, "host_id": host_ids.get(moid) or (f"moid:{moid}" if moid else None), "host_name": name})
    return {
        "ha_enabled": field(field(configuration, "dasConfig"), "enabled"),
        "ha_issues": entries, "ha_issues_complete": isinstance(issues, (list, tuple)),
    }


def _aliases(*values):
    return {str(value).strip().casefold() for value in values if value}


class InventoryFacts:
    def __init__(self, dataset) -> None:
        self.host_names = defaultdict(dict)
        self.host_facts = {}
        self.devices = defaultdict(dict)
        self.datastores = defaultdict(dict)
        self.datastore_mounts = defaultdict(dict)
        self.clusters = {}
        self.cluster_facts = {}
        self.non_vsan_hosts = set()
        self.device_datastores = defaultdict(dict)
        self.hardware = []
        self.boots = {}
        self.host_clusters = {}
        self.host_switches = {}
        self.tasks = defaultdict(list)
        self.task_history_available = False
        for record in dataset.records:
            self._index(record)

    def _index(self, record) -> None:
        entity = record.entity
        kind = entity.type.removeprefix("vim.")
        value = record.value if isinstance(record.value, dict) else {}
        if kind == "HostSystem":
            for alias in _aliases(entity.stable_id, entity.display_ref):
                self.host_names[alias][entity.stable_id] = entity
        if kind == "ClusterComputeResource":
            self.clusters[entity.stable_id] = entity
        if kind == "Datastore":
            volume_id = entity.stable_id.rstrip("/").rsplit("/", 1)[-1] if "/vmfs/volumes/" in entity.stable_id else None
            for alias in _aliases(entity.stable_id, entity.display_ref, value.get("datastore_uuid"), value.get("datastore_url"), volume_id):
                self.datastores[alias][entity.stable_id] = entity
            for mount in value.get("mounts") or []:
                for alias in _aliases(mount.get("host")):
                    self.datastore_mounts[entity.stable_id][alias] = mount
            vmfs = value.get("vmfs") if isinstance(value.get("vmfs"), dict) else {}
            for disk in vmfs.get("extent_device_ids") or []:
                self.device_datastores[str(disk).casefold()][entity.stable_id] = entity
        rule = record.metadata.get("rule_id")
        if record.selector.get("inventory_kind") == "knowledge_host":
            self.host_facts[entity.stable_id] = value
            if stamp := instant(value.get("boot_time")):
                self.boots[entity.stable_id] = stamp
            for device in value.get("devices") or []:
                for alias in device.get("aliases") or []:
                    self.devices[entity.stable_id].setdefault(alias, {}).update({k: v for k, v in device.items() if v is not None})
        if record.selector.get("inventory_kind") == "knowledge_cluster":
            self.cluster_facts[entity.stable_id] = value
        if rule == "STO-DEEP-003":
            for row in [*(value.get("target_luns") or []), *(value.get("excluded_luns") or []), *(value.get("unclassified_luns") or [])]:
                device = row.get("device_properties") or {}
                path = row.get("path_state_counts")
                for alias in _aliases(device.get("canonicalName"), device.get("uuid")):
                    facts = self.devices[entity.stable_id].setdefault(alias, {})
                    if isinstance(device.get("ssd"), bool):
                        facts.setdefault("media_ssd", device["ssd"])
                    if isinstance(path, dict):
                        states = [state for state, count in path.items() if count]
                        facts.setdefault("path_dead_now", _dead_paths(states))
                        facts.setdefault("all_paths_dead", _all_paths_dead(states))
                    if any("VMFS" in basis or "RDM" in basis for basis in row.get("shared_basis", [])):
                        facts["device_backs_datastore"] = True
        if rule == "HARD-DEEP-002":
            devices = value.get("devices") or []
            if devices and all(device.get("vsan_enabled") is False for device in devices):
                self.non_vsan_hosts.add(entity.stable_id)
            for device in devices:
                self.hardware.append((record, device))
                for alias in _aliases(device.get("canonical_name"), device.get("device_id"), device.get("object_key")):
                    if alias.startswith(("naa.", "eui.", "t10.")) and device.get("category") in {"ssd", "hdd"}:
                        facts = self.devices[entity.stable_id].setdefault(alias, {})
                        facts.setdefault("media_ssd", device["category"] == "ssd")
        if rule == "NET-DEEP-003":
            from vstacklens.deep.kb_uplinks import uplink_names

            switches = value.get("uplink_switches")
            if not isinstance(switches, list):
                switches = [*(value.get("single_or_zero_uplink_switches") or []), *(value.get("unknown_uplink_switches") or [])]
            known = [
                (row.get("name") or row.get("key"), uplink_names(row.get("uplinks")))
                for row in switches if type(row.get("uplink_count")) is int and len(uplink_names(row.get("uplinks"))) == row["uplink_count"]
            ]
            complete = bool(switches and len(known) == value.get("switch_count"))
            self.host_switches[entity.stable_id] = known, complete
        if rule == "NET-DEEP-004":
            for host in value.get("host_signatures") or []:
                if host.get("host_id") and host.get("cluster_id"):
                    self.host_clusters[host["host_id"]] = host["cluster_id"]
        if rule == "TASK-DEEP-001":
            self.task_history_available |= bool(value.get("coverage_complete"))
            for task in record.metadata.get("failed_tasks") or []:
                if task.get("entity"):
                    self.tasks[str(task["entity"]).casefold()].append(task)

    @staticmethod
    def _unique(lookup, alias) -> DeepEntity | None:
        matches = lookup.get(str(alias or "").strip().casefold(), {})
        return next(iter(matches.values())) if len(matches) == 1 else None

    def host(self, alias) -> DeepEntity | None:
        return self._unique(self.host_names, alias)

    def datastore(self, alias) -> DeepEntity | None:
        return self._unique(self.datastores, alias) or self._unique(self.device_datastores, alias)

    def nic_name(self, host, text):
        explicit = set(re.findall(r"\bvmnic[0-9]+\b", text, re.I))
        explicit = {name.casefold() for name in explicit}
        addresses = set(re.findall(r"(?<![0-9a-f:])(?:[0-9a-f]{4}:)?[0-9a-f]{2}:[0-9a-f]{2}\.[0-7](?![0-9a-f])", text, re.I))
        mapped = set()
        for record, device in self.hardware:
            if not host or record.entity.stable_id != host.stable_id:
                continue
            address = str(device.get("pci_address") or "").casefold()
            port = str(device.get("physical_nic") or "").casefold()
            if re.fullmatch(r"vmnic[0-9]+", port) and any(address in {item.casefold(), "0000:" + item.casefold()} for item in addresses):
                mapped.add(port)
        names = explicit | mapped
        return (next(iter(names)), "网卡名称或同主机唯一 PCI 对应关系") if len(names) == 1 else ("", "未能对应到唯一网卡，按主机汇总")

    def current_state(self, check, host: DeepEntity | None, target: DeepEntity, object_name: str) -> tuple[bool | None, object]:
        if check == "host_ha":
            return self._ha_state(host, target)
        if check == "vcls_not_healthy":
            status = self.cluster_facts.get(target.stable_id, {}).get("vcls_health")
            text = str(status or "").casefold()
            return (text != "healthy" if text in {"healthy", "degraded", "unhealthy", "nonhealthy"} else None), status
        if host is None:
            return None, None
        snapshot = self.host_facts.get(host.stable_id, {})
        if check == "host_not_connected":
            status = snapshot.get("connection_state")
            text = str(status or "").casefold()
            return (text != "connected" if text in {"connected", "disconnected", "notresponding"} else None), status
        if check == "vmnic_down":
            down = snapshot.get("vmnic_down", {}).get(object_name.casefold())
            return (down if type(down) is bool else None), down
        if check == "vsan_vmk_missing":
            missing = snapshot.get("vsan_vmk_missing")
            return (missing if type(missing) is bool else None), missing
        if check == "datastore_inaccessible":
            mounts = self.datastore_mounts.get(target.stable_id, {})
            mount = mounts.get(host.stable_id.casefold()) or mounts.get(host.display_ref.casefold())
            if mount:
                mounted, accessible = mount.get("mounted"), mount.get("accessible")
                bad = True if mounted is False or accessible is False else False if mounted is True and accessible is True else None
                return bad, {"mounted": mounted, "accessible": accessible}
            return None, None
        facts = self.predicates(host, object_name)
        path_states = {"device_present": "device_in_inventory", "device_paths_dead": "path_dead_now", "device_paths_all_down": "all_paths_dead"}
        if check in path_states:
            value = facts.get(path_states[check])
            return (value if type(value) is bool else None), value
        return None, None

    def _ha_state(self, host, target):
        host_id = host.stable_id if host else None
        cluster_id = self.host_clusters.get(host_id) if host else target.stable_id
        cluster = self.cluster_facts.get(cluster_id, {})
        snapshot = self.host_facts.get(host_id, {})
        status = snapshot.get("das_host_state")
        current = str(status or "").casefold()
        relevant = [
            row for row in cluster.get("ha_issues", ())
            if not host or (not row.get("host_id") and not row.get("host_name"))
            or row.get("host_id") == host_id or str(row.get("host_name") or "").casefold() == host.display_ref.casefold()
        ]
        proof = {"das_host_state": status, "ha_enabled": cluster.get("ha_enabled"), "ha_config_issues": relevant,
                 "ha_config_issues_complete": cluster.get("ha_issues_complete", False)}
        if current in _HA_FAULT or relevant:
            return True, proof
        if current in _HA_NORMAL or (not host and cluster.get("ha_enabled") is True and cluster.get("ha_issues_complete") is True):
            return False, proof
        return None, proof

    def predicates(self, host: DeepEntity | None, target: str) -> dict:
        if host is None:
            return {}
        target = target.casefold()
        scope = self.host_facts.get(host.stable_id, {})
        inventory = self.devices.get(host.stable_id, {})
        device = inventory.get(target)
        services = scope.get("vmkernel", {}).get(target, [])
        return {
            "media_ssd": (device or {}).get("media_ssd"),
            "device_is_vsan": False if host.stable_id in self.non_vsan_hosts else (device or {}).get("device_is_vsan"),
            "device_is_boot": (device or {}).get("device_is_boot"),
            "device_in_inventory": True if device is not None else False if scope.get("scsi_inventory_available") else None,
            "device_backs_datastore": True if self._unique(self.device_datastores, target) else (device or {}).get("device_backs_datastore"),
            "path_dead_now": (device or {}).get("path_dead_now"),
            "all_paths_dead": (device or {}).get("all_paths_dead"),
            "vmk_critical": True if {"management", "vsan", "iscsi", "nfs"}.intersection(services) else None,
        }
