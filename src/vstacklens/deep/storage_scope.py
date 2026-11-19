from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any


IDENTIFIER_FIELDS = ("key", "id", "uuid", "canonicalName", "deviceName", "devicePath", "value")


def identifiers(device: Any) -> set[str]:
    if isinstance(device, str):
        return {device.casefold()}
    return {str(value).casefold() for field in IDENTIFIER_FIELDS if (value := getattr(device, field, None))}


def device_properties(device: Any) -> dict:
    return {field: value for field in (
        "lunType", "deviceType", "localDisk", "isLocal", "canonicalName", "uuid", "vendor", "model",
        "transport", "busType", "isUsb", "isUSB", "isSD", "protocolEndpoint",
    ) if isinstance(value := getattr(device, field, None), (str, bool, int))}


def excluded_reason(properties: dict, adapter_types: list[str] | None = None) -> str | None:
    if properties.get("localDisk") is True or properties.get("isLocal") is True:
        return "本地磁盘属性为真"
    peripheral = str(properties.get("lunType") or properties.get("deviceType") or "").casefold()
    non_disks = {
        "tape", "printer", "processor", "worm", "cdrom", "scanner", "opticaldevice",
        "mediachanger", "communications", "storagearraycontroller", "enclosure",
    }
    if peripheral in non_disks:
        return "设备类型不是块磁盘，排除背板、控制台及其他外围设备"
    transports = [str(properties.get(field) or "").casefold() for field in ("transport", "busType")]
    transports.extend(str(item).casefold() for item in adapter_types or [])
    if any(properties.get(field) is True for field in ("isUsb", "isUSB", "isSD")) or any(
        token in transport for transport in transports for token in ("usb", "sdcard", "sd card")
    ):
        return "USB/SD 启动或传输设备"
    if properties.get("protocolEndpoint") is True:
        return "协议端点不是承载数据的共享块磁盘"
    return None


def shared_identifiers(hosts: list[Any], datastores: list[Any]) -> dict[str, list[str]]:
    shared = defaultdict(set)
    owners = defaultdict(set)
    for index, host in enumerate(hosts):
        storage = getattr(getattr(host, "config", None), "storageDevice", None)
        for device in getattr(storage, "scsiLun", []) or []:
            properties = device_properties(device)
            if excluded_reason(properties) or str(properties.get("lunType", "")).casefold() != "disk":
                continue
            for field in ("canonicalName", "uuid"):
                value = getattr(device, field, None)
                if value:
                    owners[str(value).casefold()].add(index)
    for key, host_ids in owners.items():
        if len(host_ids) > 1:
            shared[key].add("同一块磁盘由多台主机识别")
    for datastore in datastores:
        summary = getattr(datastore, "summary", None)
        shared_datastore = getattr(summary, "multipleHostAccess", None) is True or len(getattr(datastore, "host", []) or []) > 1
        if not shared_datastore:
            continue
        vmfs = getattr(getattr(datastore, "info", None), "vmfs", None)
        for extent in getattr(vmfs, "extent", []) or []:
            disk = getattr(extent, "diskName", None)
            if disk:
                shared[str(disk).casefold()].add("共享 VMFS 数据存储的磁盘区段")
    for host in hosts:
        for vm in getattr(host, "vm", []) or []:
            for device in getattr(getattr(getattr(vm, "config", None), "hardware", None), "device", []) or []:
                backing = getattr(device, "backing", None)
                if not getattr(backing, "lunUuid", None):
                    continue
                datastore = getattr(backing, "datastore", None)
                if getattr(getattr(datastore, "summary", None), "multipleHostAccess", None) is not True:
                    continue
                for key in identifiers(backing) | {str(backing.lunUuid).casefold()}:
                    shared[key].add("共享数据存储上的 RDM 映射")
    return {key: sorted(reasons) for key, reasons in shared.items()}


def storage_path_evidence(host: Any, shared: dict[str, list[str]] | None = None) -> dict | None:
    storage = getattr(getattr(host, "config", None), "storageDevice", None)
    luns = getattr(getattr(storage, "multipathInfo", None), "lun", None)
    if luns is None:
        return None
    if shared is None:
        shared = shared_identifiers([host], list(getattr(host, "datastore", []) or []))
    devices = list(getattr(storage, "scsiLun", []) or [])
    lookup = {key: device for device in devices for key in identifiers(device)}
    adapters = {str(getattr(adapter, "key", "")): adapter for adapter in getattr(storage, "hostBusAdapter", []) or []}
    targets, excluded, unknown, issues = [], [], [], []
    usable_states, bad_states = {"active", "standby"}, {"dead", "error", "off", "disabled", "lost"}
    for lun in luns or []:
        link = getattr(lun, "lun", None)
        keys = identifiers(lun) | identifiers(link)
        resolved = next((lookup[key] for key in keys if key in lookup), None)
        if resolved is None and link is not None and not isinstance(link, str):
            resolved = link
        properties = device_properties(resolved)
        keys |= identifiers(resolved)
        lun_ref = str(getattr(lun, "key", None) or getattr(lun, "id", None) or "未提供设备标识")
        paths = getattr(lun, "path", None)
        adapter_types = []
        for path in paths or []:
            adapter = adapters.get(str(getattr(path, "adapter", "")))
            if adapter:
                adapter_types.extend([type(adapter).__name__, str(getattr(adapter, "driver", ""))])
        exclusion = excluded_reason(properties, adapter_types)
        row = {"lun_ref": lun_ref, "device_properties": properties, "adapter_types": adapter_types}
        if exclusion:
            excluded.append({**row, "reason": exclusion})
            continue
        basis = sorted({reason for key in keys for reason in shared.get(key, [])})
        if not basis:
            unknown.append({**row, "reason": "未取得多主机可见性或共享 VMFS/RDM 证据"})
            continue
        counts = Counter(str(getattr(path, "pathState", "") or "unknown").casefold() for path in paths or [])
        known = sum(count for state, count in counts.items() if state in usable_states | bad_states)
        usable = sum(counts[state] for state in usable_states)
        failed = sum(counts[state] for state in bad_states)
        unknown_paths = len(paths or []) - known
        row.update(
            shared_verified=True, shared_basis=basis, path_count=len(paths or []), path_state_counts=dict(counts),
            usable_path_count=usable, failed_path_count=failed, unknown_path_count=unknown_paths,
        )
        if paths is None or not paths:
            row["status"] = "path_list_unavailable"
            row["unknown_path_count"] = max(1, unknown_paths)
        elif failed or usable < 2 and unknown_paths == 0:
            row["status"] = "redundancy_issue"
            row["risk_reasons"] = (["failed_path"] if failed else []) + (["fewer_than_two_usable_paths"] if usable < 2 else [])
            issues.append(dict(row))
        else:
            row["status"] = "partial_path_state" if unknown_paths else "redundant"
        targets.append(row)
    complete = not unknown and all(row["unknown_path_count"] == 0 for row in targets)
    return {
        "scope_status": "evaluated" if targets else "shared_scope_unconfirmed" if unknown else "no_shared_block_luns",
        "shared_scope_verified": True, "shared_block_lun_count": len(targets),
        "local_lun_excluded_count": len(excluded), "excluded_luns": excluded, "unclassified_luns": unknown,
        "expected_path_count": sum(row["path_count"] for row in targets),
        "known_path_count": sum(max(0, row["path_count"] - row["unknown_path_count"]) for row in targets),
        "unknown_path_count": sum(row["unknown_path_count"] for row in targets),
        "failed_path_count": sum(row["failed_path_count"] for row in targets),
        "single_or_zero_usable_path_count": sum(row["usable_path_count"] < 2 for row in targets),
        "issues": issues, "target_luns": targets, "coverage_complete": complete,
        "usable_path_states": sorted(usable_states), "failed_path_states": sorted(bad_states),
    }
