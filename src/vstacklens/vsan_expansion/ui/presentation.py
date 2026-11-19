"""Human-readable engineering values, independent of snapshot serialization."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import ast
from datetime import datetime, timedelta, timezone
import json
import re

_NAMES = ContextVar("vsan_expansion_display_names", default={})
KEYS = {
    "id": "对象", "name": "名称", "address": "地址", "object": "对象", "target": "目标", "number": "序号", "step": "步骤", "substep": "子步骤",
    "action": "操作", "description": "说明", "type": "类型", "status": "状态", "raw": "原始报错", "error": "错误", "error_type": "错误类型", "explanation": "中文解释", "task": "任务", "task_id": "任务",
    "before": "改前", "after": "改后", "changes": "变化", "path": "字段", "writes": "写调用", "method": "方法", "write_methods": "写方法", "parameters": "参数", "readback": "读回核实", "verify": "核实办法",
    "at": "时间", "read_at": "读取时间", "started_at": "开始时间", "completed_at": "完成时间", "ended_at": "结束时间", "operator": "确认人", "note": "备注", "source": "来源", "sources": "数据来源", "value": "实际值", "evidence": "读取证据",
    "vc": "vCenter", "vcenter": "vCenter", "cluster": "集群", "new": "新主机", "host": "主机", "new_host": "新主机", "identity": "身份", "runtime": "运行状态", "ownership": "管理归属",
    "owner": "管理归属", "location": "放置位置", "management_server_ip": "管理服务器", "connection_state": "连接状态", "connected": "已连接", "maintenance": "维护模式", "in_vcenter": "已在 vCenter", "in_cluster": "已进入目标集群", "vms": "虚拟机",
    "base": "基础配置", "hostname": "主机名", "domain": "域名", "dns_servers": "DNS 服务器", "search_domains": "DNS 搜索域", "ntp_servers": "NTP 服务器", "ntpd_running": "ntpd 运行", "ntpd_policy": "ntpd 启动策略", "esxi_license_id": "已分配的 ESXi 许可", "license_id": "ESXi 许可",
    "network": "网络", "switches": "交换机", "switch": "交换机", "switch_type": "交换机类型", "portgroups": "端口组", "portgroup": "端口组", "teaming": "网卡绑定", "policy": "策略", "active": "活动上联", "standby": "备用上联", "unused": "未用上联", "uplinks": "上联", "slot": "上联位置", "selected_nic": "所选物理网卡", "source_nic": "参考物理网卡", "nic": "物理网卡", "role": "角色", "roles": "服务标记", "vmks": "VMkernel 网卡", "device": "设备", "mask": "掩码", "gateway": "网关", "mtu": "MTU", "vlan": "VLAN", "tcpip_stack": "TCP/IP 栈", "vmotion": "vMotion", "vsan": "vSAN", "shared": "vMotion + vSAN", "management": "管理网络",
    "pnics": "物理网卡", "speed_mbps": "速率（Mbps）", "link_up": "链路 up", "pci": "PCI 地址", "mac": "MAC", "driver": "驱动", "driver_version": "驱动版本", "firmware": "固件", "model": "型号", "neighbor": "邻居", "neighbors": "邻居", "port": "端口",
    "disk_groups": "磁盘组", "disks": "磁盘", "cache": "缓存盘", "capacity": "容量盘", "size_bytes": "容量（字节）", "serial": "序列号", "ssd": "SSD", "boot": "启动盘", "partitions": "已有分区", "vmfs": "已有 VMFS", "claimed": "已被认领", "eligible": "vSAN 可用", "reasons": "原因", "fault_domain": "故障域", "capacity_bytes": "容量（字节）", "total_bytes": "裸容量（字节）", "used_bytes": "已用（字节）", "free_bytes": "可用（字节）", "used_percent": "使用率（%）",
    "mode": "模式", "configure": "按方案配置", "verify_only": "只核对", "offline": "离线演练", "simulation": "模拟", "live": "真实连接", "archive": "存档回放", "uuid": "UUID", "instance_uuid": "vCenter instanceUuid", "version": "版本", "build": "Build", "datacenter": "数据中心", "connection": "连接", "snapshot_id": "环境快照", "baseline": "扩容前基线", "snapshot": "环境快照", "final_findings": "最终检查", "host_state": "新主机当前状态", "checkpoint": "确认点", "who": "执行人", "summary": "汇总", "items": "条目", "checks": "检查项", "scope": "读取范围",
    "policy_name": "策略名称", "consistent": "一致", "forward": "本机正向解析", "reverse": "本机反向解析", "schema_version": "格式版本", "origin": "读取环境", "captured_at": "读取时间", "read_failures": "读取失败项", "readback_attempts": "读回次数", "elapsed": "耗时（秒）", "elapsed_seconds": "耗时（秒）",
    "source_vmk": "源 vmk", "source_ip": "源 IP", "target_host": "目标节点", "target_ip": "目标 IP", "count": "数量", "dont_fragment": "不分片", "payload_bytes": "负载（字节）", "large_ping": "大包连通", "small_ping": "小包连通", "healthy": "健康", "overall": "整体健康", "generated_at": "缓存生成时间", "result": "结果", "failure": "失败处理", "note_zh": "说明", "reference_only_differences": "无关配置差异（仅供参考）",
    "inventory_host_id": "vCenter 中的主机", "cluster_vm_count": "所在集群虚拟机数（台）", "datacenter_id": "目标数据中心", "vsan_enabled": "已启用 vSAN", "vxrail": "VxRail", "stretched": "延伸集群", "two_node": "双节点集群", "esa": "ESA", "cpu_vendor": "CPU 厂商", "cpu_model": "CPU 型号", "cpu_packages": "CPU 个数（个）", "cpu_cores": "CPU 核数（核）", "memory_bytes": "内存（字节）",
}
VALUES = {"true": "是", "false": "否", "none": "无", "None": "无", "standalone": "数据中心下独立主机", "target_cluster": "目标集群", "other_cluster": "其他集群", "this": "本 vCenter", "other": "其他 vCenter", "connected": "已连接", "disconnected": "已断开", "notResponding": "未响应", "vss": "标准交换机", "vds": "vDS", "active": "活动", "standby": "备用", "unused": "未用", "green": "绿色／正常", "yellow": "黄色／需确认", "red": "红色／异常", "compliant": "合规", "nonCompliant": "不合规", "unknown": "未能确认", "running": "进行中", "completed": "完成", "failed": "失败", "skipped": "跳过", "pending": "待处理"}


def display_names(snapshot):
    if snapshot is None:
        return {}
    names = {}
    for key in snapshot.get("cluster.host_ids", []):
        identity = snapshot.get(f"host.{key}.identity", {})
        names[key] = identity.get("name") or identity.get("address") or "现有节点"
    new = snapshot.get("new.identity", {})
    new_name = new.get("name") or snapshot.origin.get("new_host") or "新主机"
    for key in (new.get("uuid"), snapshot.get("new.ownership", {}).get("inventory_host_id")):
        if key:
            names[str(key)] = new_name
    for license_row in snapshot.get("vc.licenses", []):
        if license_row.get("id") and license_row.get("name"):
            names[str(license_row["id"])] = str(license_row["name"])
    cluster = snapshot.get("cluster.identity", {})
    for key in ("id", "datacenter_id"):
        if cluster.get(key):
            names[cluster[key]] = cluster.get("name" if key == "id" else "datacenter") or "目标对象"
    for observation in snapshot.reads.values():
        value = observation.value
        if isinstance(value, dict) and value.get("id") and value.get("name"):
            names[str(value["id"])] = str(value["name"])
    for host in ["new", *(f"host.{key}" for key in snapshot.get("cluster.host_ids", []))]:
        for switch in snapshot.get(host + ".network", {}).get("switches", []):
            if switch.get("id") and switch.get("name"):
                names[str(switch["id"])] = str(switch["name"])
    return names


@contextmanager
def display_scope(names):
    token = _NAMES.set(names or {})
    try:
        yield
    finally:
        _NAMES.reset(token)


def text(value, names=None):
    value = str(value)
    # Some inherited rule sentences embed Python repr values. Render those
    # fragments as fields as well, rather than exposing brackets and dicts.
    result, index = [], 0
    while index < len(value):
        if value[index] not in "[{":
            result.append(value[index])
            index += 1
            continue
        start, cursor, stack, quote, escape = index, index, [], "", False
        while cursor < len(value):
            char = value[cursor]
            if quote:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == quote:
                    quote = ""
            elif char in "'\"":
                quote = char
            elif char in "[{":
                stack.append(char)
            elif char in "]}":
                if not stack:
                    break
                stack.pop()
                if not stack:
                    break
            cursor += 1
        fragment = value[start:cursor + 1]
        parsed = None
        if len(fragment) > 2 and (value[start] == "{" or fragment[1] in "'\"{" or "," in fragment):
            try:
                parsed = ast.literal_eval(fragment)
            except (ValueError, SyntaxError):
                try:
                    parsed = json.loads(fragment)
                except (ValueError, TypeError):
                    pass
        if isinstance(parsed, (dict, list)):
            result.append(readable(parsed, names).replace("\n", "；"))
            index = cursor + 1
        else:
            result.append(value[index])
            index += 1
    value = "".join(result)
    for key, name in sorted((names or _NAMES.get()).items(), key=lambda row: len(row[0]), reverse=True):
        value = re.sub(r"(?<![A-Za-z0-9_-])" + re.escape(key) + r"(?![A-Za-z0-9_-])", lambda _: name, value)
    return re.sub(r"\b(?:host-\d+|domain-c\d+|datacenter-\d+|dvportgroup-\d+|dvs-\d+)\b", "内部对象（名称未能读取）", value)


def heading(key):
    return KEYS.get(str(key), str(key).replace("_", " "))


def readable(value, names=None, depth=0):
    if value is None:
        return "未能读取／不适用"
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, dict):
        if not value:
            return "无"
        lines = []
        for key, item in value.items():
            name = heading(key)
            body = readable(item, names, depth + 1)
            lines.append(f"{name}：{body}" if "\n" not in body else name + "：\n" + "\n".join("  " + line for line in body.splitlines()))
        return text("\n".join(lines), names)
    if isinstance(value, (list, tuple, set)):
        if not value:
            return "无"
        if all(not isinstance(item, (dict, list, tuple)) for item in value):
            return "、".join(readable(item, names, depth + 1) for item in value)
        return "\n".join(f"第 {index} 项\n" + "\n".join("  " + line for line in readable(item, names, depth + 1).splitlines()) for index, item in enumerate(value, 1))
    if isinstance(value, str):
        if re.match(r"^\d{4}-\d\d-\d\dT", value):
            try:
                stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if stamp.tzinfo:
                    return stamp.astimezone(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S 北京时间")
            except ValueError:
                pass
        return text(VALUES.get(value, value), names)
    return str(value)
