"""Readable and machine-readable reports from the read-only reader."""
from __future__ import annotations

from pathlib import Path

from vstacklens.vsan_expansion.store.repository import write_json

from ..model import MODES, size


def value(data):
    if data is None:
        return "未读到"
    return "是" if data is True else "否" if data is False else str(data)


def write_probe(path: Path, snapshot, host_id, disk_name):
    host = snapshot.host(host_id)
    disk = host.disk(disk_name)
    dependency = snapshot.dependency(disk)
    lines = ["# 磁盘维护只读探针", "",
             f"读取时间 {snapshot.captured_at}", f"vCenter {snapshot.address} · {snapshot.instance_uuid}",
             f"vCenter 版本 {value(snapshot.vcenter_version)} / {value(snapshot.vcenter_build)}",
             f"集群 {snapshot.cluster_name} / {snapshot.cluster_id}",
             f"主机 {host.name} / {host.id} · {value(host.version)} / {value(host.build)}",
             f"硬件 UUID {value(host.uuid)} · vSAN 节点 UUID {value(host.vsan_node_uuid)}",
             f"vSAN 集群 UUID {value(host.vsan_cluster_uuid)}", "",
             f"架构 {value(snapshot.architecture)} · VxRail {value(snapshot.vxrail)} · 延伸 {value(snapshot.stretched)} · 双节点 {value(snapshot.two_node)}",
             f"维护中 {value(host.maintenance)} · 实际方式 {value(host.maintenance_mode)} · 自动认领 {value(host.auto_claim)}",
             f"对象修复延迟 {value(snapshot.repair_delay_minutes)} 分钟",
             f"目标盘 {disk.name} · SCSI {value(disk.device_uuid)} · vSAN {value(disk.vsan_uuid)} · 序列号 {value(disk.serial)}",
             f"盘组 {value(disk.group_id)} · 状态 {value(disk.state)} · 盘位 {value(disk.slot)} · 定位能力 {value(disk.locator_supported)}",
             f"分区 {'未读到' if disk.partitions is None else len(disk.partitions)} · 格式 {value(disk.partition_format)}", ""]
    if snapshot.vsan_node_issue:
        lines.append(f"- {snapshot.vsan_node_issue}")
    for mode, title in MODES.items():
        estimate = host.estimates.get(mode)
        lines.append(f"- {title} · 可行 {value(estimate.feasible)} · 迁移 {size(estimate.bytes_to_move)} · "
                     f"剩余 {size(estimate.free_after)} · 生成 {value(estimate.generated_at)}" if estimate
                     else f"- {title} · 预估未读到")
    if dependency:
        lines.append(f"- DD-07 · 依赖核对到 {len(dependency.objects)} 个对象 · 缺少异盘数据或票数的对象 "
                     + ("、".join(dependency.without_healthy_copy or []) or "无"))
    else:
        issue = snapshot.evidence.get("disk_dependencies")
        lines.append(f"- DD-07 · 未能核实 · {issue.reason if issue else '未读到可绑定的组件结果'}")
    lines += ["", "JSON 保留组成员、分区摘要、判定原值和逐组件证据。"]
    path = Path(path)
    md = path.with_suffix(".md")
    if md == path:
        raise ValueError("只读探针输出需要一个 JSON 文件名")
    write_json(path, {"selected_host_id": host_id, "selected_disk": disk_name, "snapshot": snapshot.model_dump(mode="json")})
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, md
