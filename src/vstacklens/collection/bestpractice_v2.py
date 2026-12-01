"""Evidence derived from existing best-practice SDK properties."""
from __future__ import annotations

from vstacklens.collection.maintenance_sdk import field, moid, name, sequence
from vstacklens.collection.property_snapshot import SnapshotCancelledError
from vstacklens.collection.soap_read_recovery import CollectionSessionLost
from vstacklens.rules.plugins.bestpractice_options import release_tuple

HOST_OPTION = "bp_host_option:"
VM_OPTION = "bp_vm_option:"
THROTTLE_KEY = "VSAN.DomCompResyncThrottle"
_NFS = {"nfs": "NFSv3", "nfs41": "NFSv4.1"}
_MANAGEMENT_RULESETS = {"sshserver", "vsphereclient", "webaccess", "httpserver", "httpsserver", "vcenteragent"}


def requested_keys(paths, prefix):
    return {path.removeprefix(prefix) for path in paths if path.startswith(prefix)}


def selected_options(raw, keys):
    options = sequence(raw)
    if options is None:
        return None
    values = {}
    lookup = {key.casefold(): key for key in keys}
    for option in options:
        name_ = field(option, "key")
        if not isinstance(name_, str) or not name_:
            return None
        if key := lookup.get(name_.casefold()):
            value = field(option, "value")
            # SOAP integer wrappers are int subclasses. Keep booleans
            # distinct so True cannot hide a conflicting integer 1.
            if isinstance(value, int) and not isinstance(value, bool):
                value = int(value)
            elif isinstance(value, str):
                value = str(value)
            elif not isinstance(value, bool):
                value = None
            if key in values:
                previous = values[key]
                if previous != value or isinstance(previous, bool) != isinstance(value, bool):
                    value = None
            values[key] = value
    return values


def management_firewall(config):
    rulesets = sequence(field(field(config, "firewall"), "ruleset"))
    if rulesets is None:
        return None
    records = []
    for rule in rulesets:
        key = str(field(rule, "key") or "").casefold()
        service = str(field(rule, "service") or "").casefold()
        if not ({key, service} & _MANAGEMENT_RULESETS):
            continue
        enabled = field(rule, "enabled")
        controllable = field(rule, "ipListUserConfigurable")
        if enabled is False or controllable is False:
            continue
        entries = sequence(field(rule, "rule"))
        directions = [field(entry, "direction") for entry in entries or ()]
        if directions and all(direction == "outbound" for direction in directions):
            continue
        all_ip = field(field(rule, "allowedHosts"), "allIp")
        # The optional source-editability flag was introduced in 8.0 U2.
        # Its absence does not invalidate an observed allowedHosts list.
        known = enabled is True and "inbound" in directions and isinstance(all_ip, bool)
        records.append({"label": field(rule, "label") or key or service, "allows_all": all_ip if known else None})
    return records


def vcls_state(content, cluster, center_version, drs_enabled):
    version = release_tuple(center_version)
    if drs_enabled is False or (version is not None and version < (7, 0, 1)):
        return {"vcls_applicable": False, "vcls_enabled": None}
    if version is None or drs_enabled is not True:
        return {"vcls_applicable": None, "vcls_enabled": None}
    key = f"config.vcls.clusters.{moid(cluster)}.enabled"
    query = field(field(content, "setting"), "QueryOptions")
    entries = None
    if callable(query) and moid(cluster):
        from pyVmomi import vim

        try:
            entries = sequence(query(name=key))
        except vim.fault.InvalidName:
            # No override for this exact cluster means system-managed vCLS.
            return {"vcls_applicable": True, "vcls_enabled": True}
        except (SnapshotCancelledError, CollectionSessionLost):
            raise
        except Exception:
            entries = None
    matches = [field(entry, "value") for entry in entries or () if field(entry, "key") == key]
    enabled = matches[0] if len(matches) == 1 else None
    if isinstance(enabled, str):
        enabled = {"true": True, "false": False}.get(enabled.strip().casefold())
    return {"vcls_applicable": True, "vcls_enabled": enabled if isinstance(enabled, bool) else None}


def _volume_for_mount(host, path):
    if not path or field(field(host, "runtime"), "connectionState") != "connected":
        return None
    managed = field(field(host, "config"), "fileSystemVolume")
    entries = sequence(field(managed, "mountInfo"))
    key = str(path).rstrip("/")
    matches = [field(entry, "volume") for entry in entries or ()
               if str(field(field(entry, "mountInfo"), "path") or "").rstrip("/") == key]
    return matches[0] if len(matches) == 1 else None


def _consistent(values):
    known = set(v for v in values if v is not None)
    if len(known) > 1:
        return False
    return True if values and None not in values else None


def nfs_mount_facts(store, datastore_type, hosts_by_id):
    """Use the mounted Datastore association and exact per-host mount path."""
    if datastore_type not in _NFS:
        applies = False if datastore_type else None
        return {"multiple_nfs_mounts": applies, "multiple_nfs_v3_mounts": applies,
                "nfs_mount_records": None}
    mounts = sequence(field(store, "host"))
    nas = field(field(store, "info"), "nas")
    records = []
    ambiguous = mounts is None
    seen = set()
    for entry in mounts or ():
        mount = field(entry, "mountInfo")
        if field(mount, "mounted") is False:
            continue
        ref = field(entry, "key")
        host_id = moid(ref)
        if field(mount, "mounted") is not True or not host_id or host_id in seen:
            ambiguous = True
            continue
        seen.add(host_id)
        host = hosts_by_id.get(host_id, ref)
        volume = _volume_for_mount(host, field(mount, "path"))
        protocol = _NFS.get(str(field(volume, "type") or "").casefold())
        server, export = field(volume, "remoteHost"), field(volume, "remotePath")
        records.append({"主机": name(host), "协议": protocol, "服务器": server, "导出路径": export})
    applies = True if len(records) >= 2 else None if ambiguous else False
    # For the NFSv3 check do not infer the export from the common Datastore
    # info. A shared info.nas describes the datastore, not each host mount.
    protocols = [row["协议"] for row in records]
    exports = [(row["服务器"], row["导出路径"]) if row["协议"] == "NFSv3" and row["服务器"] and row["导出路径"] else None
               for row in records]
    complete = not ambiguous and nas is not None
    protocol_consistent = _consistent(protocols)
    export_consistent = _consistent(exports)
    v3_applies = applies if datastore_type == "nfs" else False
    return {
        "multiple_nfs_mounts": applies, "multiple_nfs_v3_mounts": v3_applies,
        "nfs_protocol_consistent": protocol_consistent if complete or protocol_consistent is False else None,
        "nfs_v3_export_consistent": export_consistent if complete or export_consistent is False else None,
        "nfs_mount_records": records if mounts is not None else None,
    }
