"""Explicit normalization of read-only SDK values. Unknown is never healthy."""
from __future__ import annotations

from datetime import datetime
import hashlib
import re
from typing import Any

from ..model import clean


def field(obj: Any, path: str, default=None):
    for name in path.split("."):
        if obj is None:
            return default
        obj = obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)
    return default if obj is None else obj


def plain(obj: Any, depth: int = 0):
    if depth > 12:
        return "[超过归档深度]"
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, (list, tuple)):
        return [plain(v, depth + 1) for v in obj]
    if isinstance(obj, dict):
        return clean({k: plain(v, depth + 1) for k, v in obj.items()})
    if getattr(obj, "_moId", None):
        return {"id": str(obj._moId), "type": type(obj).__name__}
    properties = getattr(type(obj), "_GetPropertyList", lambda: [])()
    if properties:
        excluded = {"dynamicType", "dynamicProperty", "licenseKey", "cookie", "sessionId", "wrappedDek", "oldWrappedDek", "kekVerifier", "dekVerifier", "oldDekVerifier", "iv"}
        return clean({p.name: plain(getattr(obj, p.name, None), depth + 1) for p in properties
                      if p.name not in excluded and not any(v in p.name.lower() for v in ("password", "secret", "token", "credential"))})
    return str(obj)


def identifier(obj) -> str:
    return str(getattr(obj, "_moId", ""))


def text(obj, path: str) -> str:
    return str(field(obj, path, ""))


def cpu_vendor(value) -> str:
    value = str(value).lower()
    return "intel" if "intel" in value else "amd" if "amd" in value else value


def identity(host):
    hardware, config = host.hardware, host.config
    packages = list(field(hardware, "cpuPkg", []))
    return {"name": host.name, "uuid": field(hardware, "systemInfo.uuid"),
            "version": field(config, "product.version"), "build": field(config, "product.build"),
            "model": field(hardware, "systemInfo.model"), "cpu_vendor": cpu_vendor(field(packages[0], "vendor", "")) if packages else None,
            "cpu_model": field(packages[0], "description") if packages else None,
            "cpu_packages": field(hardware, "cpuInfo.numCpuPackages"), "cpu_cores": field(hardware, "cpuInfo.numCpuCores"),
            "memory_bytes": field(hardware, "memorySize")}


def runtime(host):
    return {"connection_state": str(host.runtime.connectionState), "maintenance": host.runtime.inMaintenanceMode,
            "lockdown": str(field(host.config, "lockdownMode")) if field(host.config, "lockdownMode") is not None else None,
            "vms": [str(v.name) for v in host.vm]}


def base(host):
    dns = host.config.network.dnsConfig
    ntp = field(host.config, "dateTimeInfo.ntpConfig")
    services = field(host.config, "service.service", [])
    service = next((s for s in services if field(s, "key") == "ntpd"), None)
    return {"hostname": field(dns, "hostName"), "domain": field(dns, "domainName"), "dns_servers": list(field(dns, "address", [])),
            "search_domains": list(field(dns, "searchDomain", [])), "ntp_servers": list(field(ntp, "server", [])),
            "ntpd_running": field(service, "running"), "ntpd_policy": field(service, "policy")}


def nic_teaming(policy, uplink_names=None):
    mapping = uplink_names or {}
    order = field(policy, "nicOrder")
    active = list(field(order, "activeNic", []))
    standby = list(field(order, "standbyNic", []))
    active = [mapping.get(v, v) for v in active]
    standby = [mapping.get(v, v) for v in standby]
    return {"policy": field(policy, "policy"), "active": active,
            "standby": standby, "unused": sorted(set(mapping.values()) - set(active) - set(standby)) if order is not None else None}


def vlan_id(spec):
    value = field(spec, "vlanId")
    if isinstance(value, (int, str)):
        return value
    if value is not None:
        return [{"start": field(v, "start"), "end": field(v, "end")} for v in value]
    return None


def effective_policy(value, parent):
    """Resolve vDS/portgroup inherited policy values without inventing defaults."""
    if value is None or isinstance(value, dict) and value.get("inherited") is True:
        return parent
    if isinstance(value, dict) and isinstance(parent, dict):
        return {key: effective_policy(value.get(key), parent.get(key)) for key in set(parent) | set(value)}
    return value


def license_info(info, assignments=()):
    properties = {str(p.key).lower(): p.value for p in field(info, "properties", [])}
    name = text(info, "name")
    description = " ".join([name, text(info, "editionKey"), str(properties.get("productname", ""))]).lower()
    product = "vsan" if "vsan" in description else "esxi" if any(v in description for v in ("vsphere", "esxi", "esx server")) else "unknown"
    unit_raw = text(info, "costUnit").lower()
    unit = "cpu" if unit_raw in {"cpu", "cpupackage", "cpupackages"} else "core" if unit_raw in {"core", "cores", "cpucore"} else "unknown"
    total, used = field(info, "total"), field(info, "used")
    capacity_known = isinstance(total, int) and not isinstance(total, bool) and total > 0 and isinstance(used, int) and not isinstance(used, bool) and 0 <= used <= total
    # LicenseInfo.total=0 is not documented as unlimited. Preserve raw values
    # and leave remaining unknown rather than displaying a negative balance.
    remaining = total - used if capacity_known else None
    features = None
    raw_features = next((properties[k] for k in ("features", "featurelist", "feature_list", "enabledfeatures") if k in properties), None)
    if isinstance(raw_features, dict):
        features = {str(k).lower(): v for k, v in raw_features.items() if isinstance(v, bool)}
    elif isinstance(raw_features, (list, tuple)):
        features = {str(v).lower(): True for v in raw_features if isinstance(v, str)}
    for key in ("vds", "distributedvirtualswitch", "distributedvirtualswitches", "distributedswitch", "distributed_switch"):
        explicit = properties.get(key)
        if isinstance(explicit, bool) or isinstance(explicit, str) and explicit.lower() in ("true", "false"):
            features = features or {}
            features["vds"] = explicit is True or isinstance(explicit, str) and explicit.lower() == "true"
    if features is not None:
        if "vds" not in features:
            for alias in ("distributedvirtualswitch", "distributedvirtualswitches", "distributedswitch", "distributed_switch"):
                if alias in features:
                    features["vds"] = features[alias]
                    break
    expiry = next((properties[k] for k in ("expirationdate", "expirydate", "expires") if k in properties), None)
    expiry_known = expiry is not None
    if str(expiry).lower() in ("never", "perpetual", "永久授权"):
        expiry = None
    elif isinstance(expiry, datetime):
        expiry = expiry.isoformat()
    raw_key = text(info, "licenseKey")
    return {"id": hashlib.sha256(raw_key.encode()).hexdigest()[:20] if raw_key else hashlib.sha256((name + text(info, "editionKey")).encode()).hexdigest()[:20],
            "name": name, "product": product, "version": str(properties.get("productversion", "")), "edition": field(info, "editionKey"), "edition_key": field(info, "editionKey"), "unit": unit, "raw_unit": unit_raw,
            "features": features, "feature_info_known": features is not None, "existing_host_ids": [], "in_use_by": [],
            "total": total, "used": used, "remaining": remaining, "capacity_known": capacity_known, "unlimited": None,
            "capacity_note": "总量和已用均已取得" if capacity_known else "官方未定义 total=0 为不限量；总量未返回或与已用不一致时，未能确认剩余量",
            "expires_at": expiry, "expiry_known": expiry_known, "evaluation": "eval" in text(info, "editionKey").lower() or str(properties.get("licensetype", "")).lower() in ("eval", "evaluation"),
            "assigned_entity_ids": [text(a, "entityId") for a in assignments]}


def cached_health(summary):
    tests = []
    for group in field(summary, "groups", []):
        for test in field(group, "groupTests", []):
            tests.append({"id": text(test, "testId"), "name": text(test, "testName"), "status": text(test, "testHealth").lower(), "details": plain(field(test, "testDetails"))})
    return {"generated_at": plain(field(summary, "timestamp")), "overall": text(summary, "overallHealth").lower(), "tests": tests, "raw": plain(summary)}


def derived_health(summary, *, expected_empty_disk_hosts=()):
    health = cached_health(summary)
    partition_test = next((t for t in health["tests"] if "clusterpartition" in t["id"].lower() or "cluster partition" in t["name"].lower()), None)
    partition = None
    if partition_test and partition_test["status"] in ("green", "red", "yellow"):
        partition = partition_test["status"] != "green"
    object_health = field(summary, "objectHealth")
    details = field(object_health, "objectHealthDetail")
    categories = None
    if details is not None:
        categories = {}
        for row in details:
            name, count = field(row, "health"), field(row, "numObjects")
            if name is not None and count is not None:
                categories[str(name)] = count
        if details and not categories:
            categories = None
    disk_rows = field(summary, "physicalDisksHealth")
    aliases = {str(name).strip().casefold().rstrip(".") for name in expected_empty_disk_hosts if name}
    host_name = lambda host: text(host, "hostname").strip().casefold().rstrip(".")
    matched_rows = [host for host in disk_rows or [] if host_name(host) in aliases]
    empty_host = matched_rows[0] if len(matched_rows) == 1 else None
    expected_empty_name = None
    disk_issues = None
    if disk_rows:
        disk_issues = []
        complete = True
        for host in disk_rows:
            disks = field(host, "disks")
            if not disks:
                expected_empty = host is empty_host and disks == [] and text(host, "overallHealth").lower() == "green" and not field(host, "error")
                if expected_empty:
                    expected_empty_name = text(host, "hostname")
                else:
                    complete = False
            for disk in disks or []:
                statuses = [str(field(disk, k, "")).lower() for k in ("summaryHealth", "operationalHealth")]
                if not any(statuses):
                    complete = False
                elif any(v in ("red", "yellow", "error", "failed", "fault", "degraded", "absent", "pdl", "permanentdeviceloss") for v in statuses):
                    disk_issues.append(f"{text(host, 'hostname')}／{text(disk, 'name')}／{','.join(statuses)}")
                elif not any(v in ("green", "ok", "healthy", "normal", "inuse") for v in statuses):
                    complete = False
                if aliases and any(v not in ("green", "ok", "healthy", "normal", "inuse") for v in statuses):
                    complete = False  # The stage exception never fills unread disk status.
        if not complete and not disk_issues:
            disk_issues = None
    kms_tests = [t for t in health["tests"] if any(x in (t["id"] + " " + t["name"]).lower() for x in ("kmsconnect", "kms connection", "kms connectivity", "key server connection", "key management server connectivity"))]
    kms = None
    if kms_tests and all(t["status"] == "green" for t in kms_tests):
        kms = True
    elif any(t["status"] == "red" for t in kms_tests):
        kms = False
    return {"health": health, "partition": {"partitioned": partition, "test": partition_test},
            "objects": {"categories": categories}, "disks": {"issues": disk_issues, **({"expected_empty_host": expected_empty_name} if expected_empty_name else {})}, "kms": {"healthy": kms, "tests": kms_tests}}


def resync(summary):
    def first(keys):
        return next((field(summary, k) for k in keys if field(summary, k) is not None), None)
    return {"count": first(("totalObjectsToSync", "totalSyncingObjects", "syncingObjectCount", "objectCount", "totalObjects")),
            "bytes": first(("totalBytesToSync", "bytesToSync", "totalSyncingBytes")),
            "eta_seconds": first(("totalRecoveryETA", "recoveryETA", "estimatedTimeToSync", "eta")), "raw": plain(summary)}


def groups(mappings):
    def disk(d):
        cap = field(d, "capacity")
        return {"id": field(d, "canonicalName"), "model": field(d, "model"), "size_bytes": field(cap, "blockSize", 0) * field(cap, "block", 0), "ssd": field(d, "ssd")}
    result = []
    for mapping in mappings or []:
        native = field(mapping, "mapping", mapping)
        cache = field(native, "ssd")
        if cache is not None:
            result.append({"cache": disk(cache), "capacity": [disk(d) for d in field(native, "nonSsd", [])]})
    return result
