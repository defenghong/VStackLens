"""Conservative proof for OSA mirrors from a targeted physical-disk query."""
from __future__ import annotations

from collections import defaultdict
import json

from ..model import DiskDependency

SOURCE = "HostVsanInternalSystem.QueryObjectsOnPhysicalVsanDisk"
# Numeric states verified in VMware's RVC and Diagnostics reference manuals.
STATES = {5: "ACTIVE", 6: "ABSENT"}
LAYOUTS = {"Configuration", "Concatenation", "RAID_0", "RAID_1"}


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("组件响应有重复键")
        result[key] = value
    return result


def decode(payload):
    if not isinstance(payload, str) or not payload or len(payload) > 8_000_000:
        raise ValueError("组件响应为空、不是 JSON 字符串或超过上限")
    value = json.loads(payload, object_pairs_hook=_pairs)
    if not isinstance(value, dict):
        raise ValueError("组件响应根节点不是对象")
    return value


def observed_disk_components(payload, disk_uuid):
    """List the observed DOM and LSOM links for review, without granting proof."""
    if not isinstance(payload, dict):
        return None
    by_disk = payload.get("objects_on_disks")
    lsom = payload.get("lsom_objects")
    covered = by_disk.get(disk_uuid) if isinstance(by_disk, dict) else None
    if (not isinstance(covered, list) or not isinstance(lsom, dict)
            or any(not isinstance(obj, str) or not obj for obj in covered)):
        return None
    result = {obj: [] for obj in sorted(set(covered))}
    for component_id, row in sorted(lsom.items()):
        content = row.get("content") if isinstance(row, dict) else None
        if not isinstance(content, dict) or content.get("diskUuid") != disk_uuid:
            continue
        obj = content.get("compositeUuid")
        if isinstance(obj, str) and obj:
            result.setdefault(obj, []).append(component_id)
    return result


def _record(item, uuid, kind):
    if not isinstance(item, dict) or item.get("uuid") != uuid or item.get("type") != kind:
        raise ValueError(f"{kind} 条目缺失或标识不符")
    return item


def _locations(snapshot, host, target, disk_rows):
    inventory = defaultdict(list)
    for member in snapshot.hosts:
        for disk in member.disks or []:
            if disk.vsan_uuid in disk_rows:
                inventory[disk.vsan_uuid].append((member, disk))
    locations = {}
    for disk_id, row in disk_rows.items():
        owner = _record(row, disk_id, "DISK").get("owner")
        matches = inventory[disk_id]
        if len(matches) != 1 or matches[0][0].vsan_node_uuid != owner:
            raise ValueError("DISK 归属无法与唯一的主机库存设备对应")
        member, disk = matches[0]
        survives = (member.id != host.id and disk_id != target.vsan_uuid
                    and member.connected is True and member.maintenance is False
                    and disk.present is True and disk.state == "healthy" and not disk.conflicts)
        locations[disk_id] = owner, survives
    return locations


def prove(snapshot, host, disk, data):
    if issue := snapshot.vsan_node_issue:
        return DiskDependency(disk_uuid=disk.vsan_uuid, complete=False, source=SOURCE, unresolved=[issue])
    dom, lsom, disk_rows = (data.get(k) for k in ("dom_objects", "lsom_objects", "disk_objects"))
    if (snapshot.partitioned is not False or not snapshot.sync or not snapshot.sync.idle
            or any(not isinstance(x, dict) for x in (dom, lsom, disk_rows))
            or data.get("error") or data.get("partial") or data.get("truncated") or disk.vsan_uuid not in disk_rows):
        raise ValueError("未取得可交叉核对的 DOM、LSOM、DISK 完整结果")
    by_disk = data.get("objects_on_disks")
    covered = by_disk.get(disk.vsan_uuid) if isinstance(by_disk, dict) and set(by_disk) == {disk.vsan_uuid} else None
    if (not isinstance(covered, list) or not covered or any(not isinstance(uuid, str) or not uuid for uuid in covered)
            or len(set(covered)) != len(covered) or set(covered) != set(dom)):
        raise ValueError("目标盘 objects_on_disks 与 DOM 清单未能相互核对")
    locations = _locations(snapshot, host, disk, disk_rows)
    if locations[disk.vsan_uuid][0] != host.vsan_node_uuid:
        raise ValueError("组件结果的目标 DISK 与主机 vSAN 节点不一致")

    proof, unknown, dependent, degraded = {}, [], [], []
    seen_components = set()
    for object_id, record in dom.items():
        leaves = {}
        try:
            if not isinstance(record, dict) or record.get("proxy") is not None:
                raise ValueError("DOM 对象格式缺失或包含代理组件")
            config = _record(record.get("config"), object_id, "DOM_OBJECT").get("content")
            if not isinstance(config, dict) or config.get("type") != "Configuration":
                raise ValueError("DOM 对象缺少 Configuration 根")
            recoverable = _layout(config, lsom, locations, object_id, leaves)
            target = [v for v in leaves.values() if v["disk_uuid"] == disk.vsan_uuid]
            if not target or seen_components.intersection(leaves):
                raise ValueError("对象与目标盘的组件链不完整")
            seen_components.update(leaves)
            votes = sum(v["votes"] for v in leaves.values())
            surviving = sum(v["votes"] for v in leaves.values() if v["survives"])
            safe = recoverable and votes > 0 and surviving * 2 > votes
            proof[object_id] = {"components": list(leaves.values()), "votes": votes,
                                "remaining_healthy_votes": surviving, "healthy_data_elsewhere": recoverable,
                                "quorum_and_data": safe}
            if not safe:
                dependent.append(object_id)
            elif any(row["state"] != "ACTIVE" for row in target) and all(
                    row["state"] == "ACTIVE" for row in leaves.values() if row["disk_uuid"] != disk.vsan_uuid):
                degraded.append(object_id)
        except (ValueError, TypeError) as exc:
            unknown.append(object_id)
            proof[object_id] = {"components": list(leaves.values()), "unresolved": str(exc)}
    if seen_components != set(lsom):
        unknown.append("DOM 组件与 LSOM 覆盖范围不一致")
    return DiskDependency(disk_uuid=disk.vsan_uuid, source=SOURCE, complete=not unknown,
                          without_healthy_copy=sorted(dependent) if not unknown else None,
                          degraded_only_by_target=sorted(degraded) if not unknown else None,
                          objects=proof, unresolved=unknown)


def _layout(node, lsom, locations, object_id, leaves, *, depth=0):
    if not isinstance(node, dict) or depth > 16:
        raise ValueError("DOM 布局缺失或深度异常")
    kind = node.get("type")
    keys = [key for key in node if key.startswith("child-")]
    if kind in {"Component", "Witness"}:
        uid, disk_id = node.get("componentUuid"), node.get("diskUuid")
        attrs = node.get("attributes")
        if (keys or not isinstance(uid, str) or not uid or uid in leaves
                or not isinstance(disk_id, str) or disk_id not in locations or not isinstance(attrs, dict)):
            raise ValueError("组件标识、位置或属性不唯一")
        code, votes = attrs.get("componentState"), attrs.get("nVotes")
        if type(code) is not int or code not in STATES or attrs.get("staleLsn"):
            raise ValueError("组件状态码未知或存在过期标记")
        if type(votes) is not int or votes < 0:
            raise ValueError("组件缺少可核对的票数")
        owner, disk_available = locations[disk_id]
        member = _record(lsom.get(uid), uid, "LSOM_OBJECT")
        content = member.get("content")
        if (not isinstance(content, dict) or content.get("diskUuid") != disk_id
                or content.get("compositeUuid") != object_id or member.get("owner") != owner
                or attrs.get("faultDomainId") != owner
                or ("componentState" in content and content["componentState"] != code)):
            raise ValueError("组件的 DOM、LSOM 与 DISK 归属不一致")
        state = STATES[code]
        survives = disk_available and state == "ACTIVE"
        leaves[uid] = {"uuid": uid, "disk_uuid": disk_id, "node_uuid": owner, "kind": kind,
                       "state": state, "state_code": code, "votes": votes, "survives": survives}
        return survives if kind == "Component" else None
    if kind not in LAYOUTS or (kind == "Configuration" and depth != 0):
        raise ValueError("存在未识别的 OSA 布局")
    ordered = [f"child-{index}" for index in range(1, len(keys) + 1)]
    if not keys or set(keys) != set(ordered):
        raise ValueError("组件分支不完整")
    children = [_layout(node[key], lsom, locations, object_id, leaves, depth=depth + 1) for key in ordered]
    data_branches = [child for child in children if child is not None]
    if not data_branches:
        raise ValueError("布局没有数据分支")
    return (any if kind == "RAID_1" else all)(data_branches)
