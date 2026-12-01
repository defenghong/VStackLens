"""Project only fields used by the disk-maintenance workflow."""
from __future__ import annotations

from collections import Counter, defaultdict
import re

from vstacklens.vsan_expansion.model import clean
from vstacklens.vsan_expansion.readers.normalize import field

from ..model import Disk, DiskGroup, Partition


def text(value):
    return value.strip() or None if isinstance(value, str) else None


def integer(value, *, positive=False):
    return int(value) if isinstance(value, int) and not isinstance(value, bool) and value >= int(positive) else None


def boolean(value):
    return value if type(value) is bool else None


def rows(value):
    return list(value) if isinstance(value, (tuple, list)) else None


def efficiency(cfg, flag=None):
    dedup = boolean(field(cfg, "dedupEnabled"))
    compression = boolean(field(cfg, "compressionEnabled"))
    if flag is False and dedup is not True and compression is not True:
        return "none"
    if dedup is True:
        return "dedup_compression"
    if dedup is False:
        return "compression" if compression is True else "none"
    return None


def scsi(raw, *, present):
    blocks = integer(field(raw, "capacity.block"), positive=True)
    block_size = integer(field(raw, "capacity.blockSize"), positive=True)
    operations = rows(field(raw, "operationalState"))
    states = {v.casefold() for v in operations or [] if isinstance(v, str)}
    state = (None if present is None else "missing" if present is False
             else "pdl" if states & {"permanentdeviceloss", "pdl"} else "failed" if states & {"error", "failed"}
             else "healthy" if states == {"ok"} else None)
    physical = rows(field(raw, "physicalLocation"))
    ssd = boolean(field(raw, "ssd"))
    return Disk(name=text(field(raw, "canonicalName")), device_uuid=text(field(raw, "uuid")),
                vsan_uuid=text(field(raw, "vsanDiskInfo.vsanUuid")), serial=text(field(raw, "serialNumber")),
                model=text(field(raw, "model")), capacity=blocks * block_size if blocks and block_size else None,
                path=text(field(raw, "devicePath")), media="ssd" if ssd else "hdd" if ssd is False else None,
                present=present, state=state, operational=operations if all(isinstance(v, str) for v in operations or []) else None,
                location=physical if all(isinstance(v, str) for v in physical or []) else None)


def qualification(result, secrets):
    state = text(field(result, "state"))
    error = field(result, "error")
    if error is None:
        return state, True if state == "eligible" else False if state in {"ineligible", "inUse"} else None, None
    fault = field(error, "fault") or error
    kind = type(fault).__name__
    messages = [field(fault, "msg"), field(error, "localizedMessage")]
    messages.extend(field(entry, "message") or field(entry, "key") for entry in rows(field(fault, "faultMessage")) or [])
    reason = clean(" · ".join(dict.fromkeys([kind, *(v for v in messages if isinstance(v, str) and v)])), secrets)
    disk = field(result, "disk")
    device = field(fault, "device")
    same = not device or device in {field(disk, "canonicalName"), field(disk, "devicePath"), field(disk, "deviceName")}
    partition_only = (kind.rsplit(".", 1)[-1] == "DiskHasPartitions" and state == "ineligible" and same
                      and not field(fault, "faultCause") and field(result, "degraded") is not True)
    return ("ineligible_partitions", False, reason) if partition_only else (state, None, reason)


def _merge(left: Disk, right: Disk):
    for key in ("device_uuid", "vsan_uuid", "serial", "capacity", "media", "location"):
        before, incoming = getattr(left, key), getattr(right, key)
        # Empty locations mean no location returned by that source.
        if before not in (None, []) and incoming not in (None, []) and before != incoming:
            if key not in left.conflicts:
                left.conflicts.append(key)
        elif before in (None, []) and incoming not in (None, []):
            setattr(left, key, incoming)


def _mapping(row):
    nested = field(row, "mapping")
    return nested if nested is not None else row


def partitions_for_disk(partition_rows, disk):
    names = {name for name in (disk.name, disk.path) if name}
    hits = [row for row in partition_rows or [] if field(row, "deviceName") in names]
    if len(hits) != 1:
        return None, None
    parts = rows(field(hits[0], "spec.partition"))
    if parts is None:
        return None, None
    result = []
    for part in parts:
        number, kind = integer(field(part, "partition")), text(field(part, "type"))
        if number is None or not kind:
            return None, None
        if number > 0 and kind.lower() not in {"unused", "empty"}:
            result.append(Partition(number=number, kind=kind, start_sector=integer(field(part, "startSector")),
                                    end_sector=integer(field(part, "endSector"))))
    return result, text(field(hits[0], "spec.partitionFormat"))


def inventory(luns, native_maps, extended_maps, qualification_rows, partition_rows, mount_rows,
              rdm_refs, boot, secrets):
    native_index = defaultdict(list)
    disks = []
    for raw in luns or []:
        if field(raw, "lunType") != "disk" and field(raw, "capacity") is None:
            continue
        disk = scsi(raw, present=True)
        native_index[disk.name].append(disk)
        disks.append(disk)
    local, extended = defaultdict(list), defaultdict(list)
    for maps, index in ((native_maps, local), (extended_maps, extended)):
        for row in maps or []:
            cache_name = field(_mapping(row), "ssd.canonicalName")
            if cache_name:
                index[cache_name].append(row)
    groups = []
    for cache_name in dict.fromkeys([*local, *extended]):
        local_rows, ext_rows = local[cache_name], extended[cache_name]
        chosen = (ext_rows or local_rows)[0]
        mapping = _mapping(chosen)
        raw_cache = field(mapping, "ssd")
        raw_members = rows(field(mapping, "nonSsd"))
        if raw_members is None:
            continue
        cache = scsi(raw_cache, present=False if luns is not None else None)
        members = [scsi(raw, present=False if luns is not None else None) for raw in raw_members]
        group_conflict = len(local_rows) > 1 or len(ext_rows) > 1
        if local_rows and ext_rows:
            other = _mapping(local_rows[0])
            _merge(cache, scsi(field(other, "ssd"), present=None))
            other_rows = rows(field(other, "nonSsd"))
            names = Counter(member.name for member in members)
            if other_rows is None or Counter(field(r, "canonicalName") for r in other_rows) != names:
                group_conflict = True
            else:
                for member in members:
                    matches = [r for r in other_rows if field(r, "canonicalName") == member.name]
                    if len(matches) != 1:
                        group_conflict = True
                    else:
                        _merge(member, scsi(matches[0], present=None))
        group_id = cache.vsan_uuid
        if not group_id or any(not m.name for m in members):
            group_conflict = True
        for index, candidate in enumerate([cache, *members]):
            matching = native_index[candidate.name]
            disk = matching[0] if len(matching) == 1 else candidate
            if not matching:
                disks.append(disk)
                native_index[disk.name].append(disk)
            _merge(disk, candidate)
            disk.conflicts = list(dict.fromkeys([*disk.conflicts, *candidate.conflicts]))
            if group_conflict or len(matching) > 1 or (disk.group_id and disk.group_id != group_id):
                disk.conflicts.append("磁盘组成员来源不一致或身份不足")
            disk.group_id, disk.role = group_id, "cache" if index == 0 else "capacity"
        if group_id:
            all_flash = boolean(field(chosen, "isAllFlash"))
            mounted = boolean(field(chosen, "isMounted"))
            if mounted is None:
                mounted = boolean(field(chosen, "mounted"))
            groups.append(DiskGroup(id=group_id, cache=cache.name, members=[m.name for m in members if m.name],
                                    all_flash=all_flash, mounted=mounted,
                                    efficiency=efficiency(field(chosen, "dataEfficiencyConfig"), field(chosen, "isDataEfficiency"))))
    by_name = defaultdict(list)
    for result in qualification_rows or []:
        by_name[field(result, "disk.canonicalName")].append(result)
    mounts_known = mount_rows is not None
    vmfs = set()
    for row in mount_rows or []:
        volume_type = field(row, "volume.type")
        if volume_type is None:
            mounts_known = False
        if volume_type == "VMFS":
            extents = rows(field(row, "volume.extent"))
            if not extents or any(not field(e, "diskName") for e in extents):
                mounts_known = False
            vmfs.update(field(e, "diskName") for e in extents or [])
    for disk in disks:
        matches = by_name[disk.name]
        if len(matches) == 1:
            qdisk = scsi(field(matches[0], "disk"), present=None)
            _merge(disk, qdisk)
            disk.qualification, disk.eligible, disk.qualification_reason = qualification(matches[0], secrets)
            if field(matches[0], "degraded") is True:
                disk.qualification_reason = (disk.qualification_reason or "") + " · SDK 报告资格降级"
                disk.eligible = None
            ref_uuid = text(field(matches[0], "vsanUuid"))
            if disk.vsan_uuid and ref_uuid and disk.vsan_uuid != ref_uuid:
                disk.conflicts.append("QueryDisksForVsan.vsanUuid")
            disk.vsan_uuid = disk.vsan_uuid or ref_uuid
            if disk.role and disk.eligible is True:
                disk.conflicts.append("已有 vSAN 成员角色与可认领资格矛盾")
        elif len(matches) > 1:
            disk.conflicts.append("重复资格结果")
        disk.partitions, disk.partition_format = partitions_for_disk(partition_rows, disk)
        boot_key = text(field(boot, "currentBootDeviceKey"))
        boot_device = next((b for b in rows(field(boot, "bootDevices")) or [] if field(b, "key") == boot_key), None)
        boot_string = " ".join(v for v in [boot_key, text(field(boot_device, "description"))] if v)
        boot_match = any(re.search(r"(?<![\w.:-])" + re.escape(v) + r"(?![\w.:-])", boot_string)
                         for v in (disk.name, disk.path) if v)
        # An incomplete partition inventory cannot exclude a protected system disk.
        system_part = any(p.kind.casefold() in {"system", "systempartition", "efi", "efisystem", "bootbank",
                                               "esxosdata", "vmfsl", "vmfs-l", "vsan"}
                          for p in disk.partitions or [])
        usage = []
        if boot_match or system_part:
            usage.append("系统、启动或 vSAN 分区")
        if disk.name in vmfs:
            usage.append("VMFS")
        if rdm_refs is not None and any(ref in {disk.name, disk.path, disk.device_uuid} for ref in rdm_refs):
            usage.append("虚拟机原始设备")
        if disk.role or disk.vsan_uuid or disk.qualification == "inUse":
            usage.append("vSAN 成员或残留身份")
        known_free = (mounts_known and rdm_refs is not None and disk.partitions is not None
                      and (disk.eligible is True or (disk.qualification == "ineligible_partitions"
                          and bool(disk.partitions) and all(p.kind.casefold() in {"vmfs", "basicdata"}
                                                           for p in disk.partitions))))
        disk.occupied = True if usage else False if known_free else None
        disk.usage = usage if usage or known_free else None
    return (disks if luns is not None or disks else None,
            groups if native_maps is not None or extended_maps is not None else None)
