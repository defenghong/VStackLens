"""Stable configuration/risk identity, excluding sampling times and counters."""
from __future__ import annotations

from copy import deepcopy
import json

from ..model import digest, health_risk_items
from ..read_status import comparable_read_value, critical_read_failures, unread_auxiliary

FINGERPRINT_VERSION = 3


def configuration_state(snapshot, expected_new_node_uuid=None, *, version=FINGERPRINT_VERSION):
    values = {}
    new_id = snapshot.get("new.ownership", {}).get("inventory_host_id")
    for key, item in snapshot.reads.items():
        if new_id and key.startswith(f"host.{new_id}."):
            continue  # Same new host is already represented by new.*.
        if key in ("vc.about", "cluster.identity", "cluster.settings", "cluster.host_ids", "vc.licenses", "cluster.vsan_license", "new.connection", "new.ownership", "new.esxi_license") or key.startswith(("new.", "host.")) and key.rsplit(".", 1)[-1] in ("identity", "runtime", "base", "network", "disks", "disk_groups", "vsan", "esxi_license"):
            value = item.value
            if key.startswith("host.") and key.endswith(".vsan") and isinstance(value, dict):
                value = deepcopy(value)
                status = value.get("status", {})
                if isinstance(status.get("memberUuid"), list):
                    # Only the proven new vSAN node is an expected addition.
                    status["memberUuid"] = sorted(u for u in status["memberUuid"] if u != expected_new_node_uuid)
            if key == "new.esxi_license":
                continue  # Assignment identity is authoritative in new.ownership.
            if key.endswith(".identity") and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k not in ("name", "address")}
            if key == "new.ownership" and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k not in ("cluster_vm_count", "fault_domain")}
            if key == "new.vsan" and snapshot.get("new.ownership", {}).get("location") == "target_cluster":
                value = {k: (value or {}).get(k) for k in ("enabled", "member", "uuid")}
                value["node_uuid"] = (item.value or {}).get("status", {}).get("nodeUuid")
            if key == "vc.licenses" and isinstance(value, list):
                value = [{k: v for k, v in row.items() if k not in ("used", "remaining")} for row in value]
            elif key.endswith(".esxi_license") or key == "cluster.vsan_license":
                value = {k: v for k, v in (value or {}).items() if k not in ("used", "remaining")}
            if key == "cluster.host_ids" and isinstance(value, list):
                value = sorted(value)
            if key.endswith(".runtime") and not key.startswith("new.") and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k != "vms"}
            if version >= 3 and key.endswith(".network"):
                value = ordered_network(value)
            values[key] = {"status": item.status, "value": stable_value(value), "error": item.error}
    health = snapshot.get("cluster.health", {})
    values["health_risks"] = health_risk_items(health.get("tests", []))
    values["cluster_partition"] = snapshot.get("cluster.partition", {}).get("partitioned")
    values["objects"] = snapshot.get("cluster.objects", {}).get("categories")
    resync = snapshot.get("cluster.resync", {})
    values["resync_active"] = None if resync.get("count") is None else bool(resync.get("count") or resync.get("bytes"))
    percent = snapshot.get("cluster.capacity", {}).get("used_percent")
    values["capacity_high"] = None if percent is None else percent >= 80
    values["capacity_total"] = snapshot.get("cluster.capacity", {}).get("total_bytes")
    ownership = snapshot.get("new.ownership", {})
    values["other_active_cluster"] = ownership.get("location") == "other_cluster" and bool(ownership.get("cluster_vm_count"))
    hardware = snapshot.get("new.identity", {})
    assigned = snapshot.get("new.ownership", {}).get("esxi_license_id")
    in_vsan = snapshot.get("new.vsan", {}).get("member") is True
    license_rows = [*snapshot.get("vc.licenses", []), snapshot.get("cluster.vsan_license", {})]
    bands = {}
    for row in license_rows:
        cost = hardware.get("cpu_packages") if row.get("unit") == "cpu" else hardware.get("cpu_cores") if row.get("unit") == "core" else None
        if row.get("id") == assigned or row.get("product") == "vsan" and in_vsan:
            cost = 0
        remaining = row.get("remaining")
        bands[str(row.get("id"))] = remaining >= cost if remaining is not None and cost is not None else None
    values["license_capacity_bands"] = bands
    from ..checks.rules import dt
    nt, vt = dt(snapshot.get("new.time")), dt(snapshot.get("vc.time"))
    values["clock_bad"] = abs((nt - vt).total_seconds()) > 60 if nt and vt else None
    return values


def stable_value(value):
    if isinstance(value, dict):
        return {k: stable_value(v) for k, v in value.items() if k not in ("raw", "raw_qualification", "read_at", "timestamp", "captured_at", "generated_at", "partition_info", "boot_evidence", "in_use_by", "existing_host_ids")}
    if isinstance(value, list):
        rows = [stable_value(v) for v in value]
        return sorted(rows, key=digest) if all(isinstance(v, dict) for v in rows) else rows
    return value


def ordered_network(value):
    """Normalize inventories and service flags. Keep teaming and DNS priority."""
    if isinstance(value, dict):
        return {
            key: sorted(child) if key == "roles" and isinstance(child, list) and all(isinstance(role, str) for role in child)
            else ordered_network(child)
            for key, child in value.items()
        }
    if isinstance(value, list):
        rows = [ordered_network(row) for row in value]
        return sorted(rows, key=digest) if all(isinstance(row, dict) for row in rows) else rows
    return value


def configuration_fingerprint(snapshot, expected_new_node_uuid=None, *, version=FINGERPRINT_VERSION):
    return digest(configuration_state(snapshot, expected_new_node_uuid, version=version))


def comparison_states(before, after, expected_new_node_uuid=None, *, version=FINGERPRINT_VERSION):
    """Keep the canonical fingerprint format; mask missing auxiliary inputs in paired comparisons."""
    left, right = (configuration_state(s, expected_new_node_uuid, version=version) for s in (before, after))
    unread = unread_auxiliary(before, after)
    derived = {
        "cluster.health": ("health_risks",),
        "cluster.partition": ("cluster_partition",),
        "cluster.objects": ("objects",),
        "cluster.resync": ("resync_active",),
        "cluster.capacity": ("capacity_high", "capacity_total"),
        "new.time": ("clock_bad",),
        "vc.time": ("clock_bad",),
    }
    for state in (left, right):
        for key in unread:
            state.pop(key, None)
            for field in derived.get(key, ()):
                state.pop(field, None)
        if "cluster.vsan_license" in unread:
            # Keep the ESXi inventory's capacity bands in the comparison.
            ids = {str(s.get("cluster.vsan_license", {}).get("id")) for s in (before, after)}
            state["license_capacity_bands"] = {k: v for k, v in state["license_capacity_bands"].items() if k not in ids}
        for key, row in state.items():
            if key.endswith((".network", ".disks")) and isinstance(row, dict):
                value = row["value"]
                comparable = comparable_read_value(key, value, unread)
                if comparable is not value:
                    row["value"] = stable_value(comparable)
    return left, right


def matches_configuration(snapshot, expected, baseline, expected_new_node_uuid=None, *, version=FINGERPRINT_VERSION):
    """Only use a paired comparison against the snapshot for the approved digest."""
    if configuration_fingerprint(snapshot, expected_new_node_uuid, version=version) == expected:
        return True
    if baseline is None or configuration_fingerprint(baseline, expected_new_node_uuid, version=version) != expected:
        return False
    left, right = comparison_states(baseline, snapshot, expected_new_node_uuid, version=version)
    return left == right


def configuration_changes(before, after, expected_new_node_uuid=None):
    """Short field-level differences with inventory IDs rendered as host names."""
    if critical_read_failures(before) or critical_read_failures(after):
        return []
    names = {}
    for s in (before, after):
        for key in s.reads:
            if key.startswith("host.") and key.endswith(".identity"):
                row = s.get(key, {})
                names[key.split(".")[1]] = row.get("name") or row.get("address") or "现有主机"
        own = s.get("new.ownership", {})
        if own.get("inventory_host_id"):
            names[own["inventory_host_id"]] = s.origin.get("new_host") or "新主机"
    old, new = comparison_states(before, after, expected_new_node_uuid)
    grouped = network_changes(before, after)
    network_sources = {"new.network", *(f"host.{host}.network" for host in before.get("cluster.host_ids", []))}
    for source in old.keys() & new.keys() & network_sources:
        if source.endswith(".network") and old[source]["status"] == new[source]["status"] == "ok":
            if isinstance(old[source]["value"], dict) and isinstance(new[source]["value"], dict):
                old[source]["value"] = {}
                new[source]["value"] = {}
    return grouped + value_changes(old, new, names)


def index_network(value):
    """Index the normalized read by object so port-group changes have one row."""
    indexes = {"switches": "name", "portgroups": "name", "vmks": "device", "pnics": "device", "uplinks": "name"}
    if not isinstance(value, dict):
        return value
    result = {}
    for key, rows in value.items():
        identity = indexes.get(key)
        if identity and isinstance(rows, list) and all(isinstance(row, dict) and row.get(identity) for row in rows):
            indexed = {str(row[identity]): index_network(row) for row in rows}
            if len(indexed) == len(rows):
                result[key] = indexed
                continue
        result[key] = index_network(rows)
    return result


def network_changes(before, after):
    """Coalesce the same change across hosts and its VLAN echo on each vmk."""
    new_id = after.get("new.ownership", {}).get("inventory_host_id")
    hosts = {"new": after.origin.get("new_host") or "新主机"}
    for host_id in before.get("cluster.host_ids", []):
        if host_id != new_id:
            identity = after.get(f"host.{host_id}.identity", {})
            hosts[f"host.{host_id}"] = identity.get("name") or identity.get("address") or host_id
    grouped = {}
    unread = unread_auxiliary(before, after)
    for prefix, name in hosts.items():
        source = prefix + ".network"
        if not before.known(source) or not after.known(source):
            continue
        left, right = (index_network(stable_value(ordered_network(comparable_read_value(source, s.get(source), unread))))
                       for s in (before, after))
        if not isinstance(left, dict) or not isinstance(right, dict):
            continue
        changes = value_changes(left, right)
        by_path = {row["path"]: (row["before"], row["after"]) for row in changes}
        for row in changes:
            path = row["path"]
            if path.startswith("vmks.") and path.endswith(".vlan"):
                device = path.removeprefix("vmks.").removesuffix(".vlan")
                old_vmk, new_vmk = (s.get("vmks", {}).get(device, {}) if isinstance(s.get("vmks"), dict) else {} for s in (left, right))
                switch, group = new_vmk.get("switch"), new_vmk.get("portgroup")
                port_vlan = f"switches.{switch}.portgroups.{group}.vlan"
                if (switch, group) == (old_vmk.get("switch"), old_vmk.get("portgroup")) and by_path.get(port_vlan) == (row["before"], row["after"]):
                    path = port_vlan
            if path.endswith(".vlan"):
                path = path.removesuffix(".vlan") + " VLAN"
            if ".portgroups." in path:
                switch, group = path.removeprefix("switches.").split(".portgroups.", 1)
                path = f"端口组 {switch} / {group}"
            lookup = (path, row["before"], row["after"])
            merged = grouped.setdefault(lookup, {**row, "path": path, "objects": []})
            if name not in merged["objects"]:
                merged["objects"].append(name)
    for row in grouped.values():
        row["objects"].sort()
    return sorted(grouped.values(), key=lambda row: (row["path"], row["before"], row["after"]))


def value_changes(before, after, names=None):
    names = names or {}
    def display(value):
        text = json.dumps(value, ensure_ascii=False, default=str)
        for key in sorted(names, key=len, reverse=True):
            text = text.replace(key, names[key])
        return text[:360] + ("…" if len(text) > 360 else "")
    def flatten(value, prefix=""):
        if isinstance(value, dict) and value:
            return {k: v for name, row in value.items() for k, v in flatten(row, prefix + "." + name if prefix else name).items()}
        return {prefix: value}
    old, new = (flatten(s) for s in (before, after))
    return [{"path": display(key).strip('"'), "before": display(old.get(key)), "after": display(new.get(key))}
            for key in sorted(set(old) | set(new)) if old.get(key) != new.get(key)]
