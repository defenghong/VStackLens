"""Customer observations and unit-bearing detail columns for maintenance checks."""
from __future__ import annotations

from collections.abc import Iterable


DETAIL_HEADERS = {
    "HOST-TIME-SYNC": ("NTP 服务器数（个）", "NTP 服务状态"),
    "HOST-CLOCK-OFFSET": ("时间偏差（秒）",),
    "HOST-DNS": ("DNS 服务器数（个）",),
    "HOST-HARDWARE-HEALTH": ("部件类型", "部件名称", "状态"),
    "NET-MGMT-REDUNDANCY": ("交换机", "上联与承载流量", "等级"),
    "NET-VMK-MTU": ("网络", "配置项", "各主机配置", "等级"),
    "HOST-PNIC": ("物理网卡", "交换机", "链路现状", "等级"),
    "CLUSTER-ESXI-VERSION": ("主机", "ESXi 版本", "构建号"),
    "CLUSTER-EVC": ("主机", "主机 EVC 模式", "集群 EVC 模式"),
    "CLUSTER-HA-HEARTBEAT": ("实际心跳数据存储数（个）", "数据存储名称"),
    "HOST-UNPLANNED-REBOOT": ("事件或启动时间", "判断依据"),
    "VC-FILE-BACKUP": ("备份状态", "最近任务完成时间", "最近成功时间"),
    "VC-PARTITION": ("分区", "使用率（%）", "剩余空间（GB）"),
    "VC-AUTO-SERVICES": ("服务名称", "状态"),
    "VC-STS-CERTIFICATE": ("证书主体", "签发者", "到期日", "剩余有效期（天）"),
    "VC-TRUSTED-ROOT": ("证书主体", "签发者", "到期日", "剩余有效期（天）"),
    "VSAN-CLUSTER-HEALTH": ("健康检查项", "设备状态", "等级"),
    "CLUSTER-DRS-PLACEMENT": ("规则名称", "部署要求", "涉及虚拟机"),
    "CLUSTER-VMCP": ("缺少的存储故障响应",),
    "NET-DVS-MEMBER": ("分布式交换机", "成员主机", "状态"),
    "NET-DVS-HEALTH": ("分布式交换机", "成员主机", "上联", "端口组", "VLAN 编号", "交换机 MTU（字节）", "不匹配项"),
    "VM-GUEST-DISK": ("分区", "容量（GB）", "剩余空间（GB）", "剩余比例（%）"),
}

HARDWARE_STATUS = {"red": "红色，严重异常", "yellow": "黄色，需要关注"}
BACKUP_STATUS = {
    "unconfigured": "自动文件备份未配置",
    "failed": "最近一次已结束的备份任务失败",
    "overdue": "按计划应执行的备份超过 7 天未成功",
    "ok": "有近期成功备份",
}
VMCP_RESPONSE = {"APD": "存储暂时不可访问（APD）", "PDL": "存储永久丢失（PDL）"}
STORAGE_UNREPORTED = "主机未上报存储控制器状态（通常需安装服务器厂商的管理组件）"
PARTITIONS_UNREPORTED = "该版本 vCenter 不提供根分区、启动分区的使用率"
REBOOT_UNCONFIRMED = "近 7 天有重启，未能确认是否人工操作，不计为问题"


def _number(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return "资料不足"
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _time(value):
    from vstacklens.reports.customer_format import local_time_text

    return local_time_text(value) if value else "资料不足"


def _list(values):
    return "、".join(str(value) for value in values or ())


def _row_values(rows, *fields):
    return [[str(item.get(field) or "") for field in fields] for item in rows or ()]


def _ntp(props):
    count = props.get("ntp_server_count")
    running = props.get("ntp_service_running")
    service = {True: "正在运行", False: "未运行"}.get(running, "资料不足")
    lines = []
    if count is not None:
        lines.append(f"已配置 {_number(count)} 个 NTP 服务器")
    if running is not None:
        lines.append(f"NTP 服务{service}")
    return "，".join(lines), [[_number(count), service]] if lines else []


def _clock(props):
    offset = _number(props.get("host_clock_offset_seconds"))
    return f"与 vCenter 的时间偏差至少为 {offset} 秒", [[offset]]


def _dns(props):
    count = _number(props.get("host_dns_server_count"))
    return f"已配置 {count} 个 DNS 服务器", [[count]]


def _hardware(props):
    rows = [[row.get("component_type", "传感器"), row.get("component", ""), HARDWARE_STATUS.get(row.get("status"), "资料不足")]
            for row in props.get("host_hardware_health_issues") or ()]
    summary = f"{len(rows)} 项已读取的硬件部件状态需要关注" if rows else "已读取部件状态正常"
    return "。".join([summary, *hardware_coverage_notes(props)]), rows


def hardware_coverage_notes(props):
    unread = list(props.get("host_hardware_unread_components") or ())
    notes = []
    if props.get("host_hardware_storage_unreported"):
        notes.append(STORAGE_UNREPORTED)
        unread = [label for label in unread if label != "存储控制器或磁盘"]
    if unread:
        notes.append(f"以下部件的部分或全部状态未取得：{_list(unread)}")
    return notes


def _service_uplinks(props):
    rows = []
    for row in props.get("service_uplink_issues") or ():
        uplinks = row["uplinks"]
        labels = _list(row["services"])
        detail = f"只有 1 条上联（{uplinks[0]}）" if uplinks else "配置 0 条上联"
        grade = "P2" if row["carries_storage"] else "P3"
        rows.append([row["switch"], detail + ("，承载 " if labels.startswith("vSAN") else "，承载") + labels, grade])
    summary = f"{len(rows)} 个交换机的物理上联少于 2 条" if rows else "已读取交换机的物理上联满足冗余要求"
    return "。".join(filter(None, (summary, uplink_coverage_note(props)))), rows


def uplink_coverage_note(props):
    missing = props.get("service_uplink_missing")
    return f"未能核实：{_list(missing)}" if missing else ""


VMK_FIELDS = {"mtu": "MTU", "vlan": "VLAN 编号", "binding": "网卡绑定"}


def vmkernel_coverage_note(props):
    missing = [VMK_FIELDS[key] for key in props.get("vmkernel_consistency_missing") or () if key in VMK_FIELDS]
    return f"部分主机未取得可比的配置：{_list(missing)}" if missing else ""


def _vmkernel_config(props):
    def value_text(dimension, value):
        if dimension == "mtu":
            return f"{value} 字节"
        if dimension == "vlan":
            return _list(lo if lo == hi else f"{lo}–{hi}" for lo, hi in value)
        active, standby = value
        return f"活动上联 {_list(active) or '无'}，备用上联 {_list(standby) or '无'}"

    rows = []
    for item in props.get("vmkernel_consistency_issues") or ():
        dimension = item["dimension"]
        observed = [f"{row['host']} {row['device']}：{value_text(dimension, row['value'])}" for row in item["observations"]]
        label = item["network"] + ("（承载 vSAN 流量）" if item["vsan"] else "")
        rows.append([label, VMK_FIELDS[dimension], "\n".join(observed), "P2" if item["vsan"] else "P3"])
    summary = "同集群同一 VMkernel 网络存在已核实的配置差异" if rows else "已比较的 VMkernel 网络配置一致"
    return "。".join(filter(None, (summary, vmkernel_coverage_note(props)))), rows


def _nic_links(props):
    rows = []
    for item in props.get("physical_nic_uplink_down") or ():
        count = item["remaining"]
        if item["complete"]:
            detail = f"链路断开，该交换机剩余 {count} 条可用上联"
        else:
            detail = f"链路断开，已确认 {count} 条剩余上联可用，部分上联状态未取得"
        rows.append([item["device"], item["switch"], detail, "P2" if item["redundancy_lost"] else "P3"])
    for item in props.get("link_speed_detail") or ():
        if item.get("status") == "degraded":
            actual = _number(item.get("actual_speed_mb"))
            detail = f"链路速率异常，实际 {actual} Mb/s"
            if item.get("configured_speed_mb") is not None:
                detail += f"，配置 {item['configured_speed_mb']} Mb/s"
            rows.append([item["device"], _list(item.get("assigned_switches")), detail, "P2"])
    return f"{props['physical_nic_link_issue_count']} 个物理网卡链路异常" if rows else "已读取的物理上联链路正常", rows


def _cluster_versions(props):
    rows = [[row["host"], row["version"] or "资料不足", row["build"] or "资料不足"]
            for row in props.get("host_version_builds") or ()]
    summary = "集群内 ESXi 版本或构建号存在差异" if props["host_version_distinct_count"] > 1 else "已取得的 ESXi 版本和构建号一致"
    return summary, rows


def _cluster_evc(props):
    rows = [[row["host"], row["mode"], props["evc_mode"]] for row in props.get("evc_host_mode_mismatches") or ()]
    if rows:
        return "部分主机当前 EVC 模式与集群设置不一致", rows
    return ("已启用 EVC" if props.get("evc_enabled") else "未启用 EVC"), []


def _vsan_health(props):
    health = props["vsan_standard_health"]
    colors = {"red": "红色", "yellow": "黄色"}
    rows = [[row["label"], colors[row["status"]], row["level"]] for row in health["issues"]]
    notes = [f"vSAN 健康检查发现 {len(rows)} 项异常" if rows else "已判断的 vSAN 健康检查通过"]
    if health["unconfirmed_count"]:
        notes.append("部分健康检查状态未取得")
    if health["ungraded_abnormal_count"]:
        notes.append(f"另有 {health['ungraded_abnormal_count']} 项平台提示未匹配到已统一等级的健康项")
    return "。".join(notes), rows


def _heartbeat(props):
    count = _number(props.get("ha_heartbeat_observed_count"))
    return f"HA 实际使用 {count} 个心跳数据存储，建议至少 2 个", [[count, _list(props.get("ha_heartbeat_observed_names"))]]


def _reboot(props):
    times = props.get("host_unplanned_restart_times") or ()
    rows = [[_time(stamp), "有异常停机事件"] for stamp in times]
    summary = f"近 7 天确认 {len(times)} 次非计划重启" if times else ""
    if props.get("host_restart_unconfirmed"):
        rows.append([_time(props.get("host_recent_boot_at")), REBOOT_UNCONFIRMED])
        summary = "。".join(filter(None, (summary, REBOOT_UNCONFIRMED)))
    return summary or "近 7 天未发现已确认的非计划重启", rows


def _backup(props):
    status = BACKUP_STATUS.get(props.get("vc_backup_state"), "")
    return status, [[status, _time(props.get("vc_backup_last_job")), _time(props.get("vc_backup_last_success"))]] if status else []


def _partition(props):
    max_used = _number(props.get("vc_partition_max_used_percent"))
    details = sorted(props.get("vc_partition_details") or (), key=lambda row: -row["used_percent"])
    warning = props.get("partition_warning_percent", 80)
    rows = [[row["partition"], _number(row["used_percent"]), _number(row["remaining_gb"])]
            for index, row in enumerate(details) if index < 5 or row["used_percent"] >= warning]
    return "。".join([f"已读取分区的最高使用率为 {max_used}%", *partition_coverage_notes(props)]), rows


def partition_coverage_notes(props):
    unreported = props.get("vc_partition_unreported") or ()
    missing = props.get("vc_partition_missing") or ()
    notes = []
    if set(unreported) == {"root", "boot"}:
        notes.append(PARTITIONS_UNREPORTED)
    elif unreported:
        labels = {"root": "根分区", "boot": "启动分区"}
        partitions = _list(labels[key] for key in unreported if key in labels)
        if partitions:
            notes.append(f"该版本 vCenter 不提供{partitions}的使用率")
    if missing:
        notes.append(f"未取得这些分区的使用率：{_list(missing)}")
    return notes


def _services(props):
    rows = _row_values(props.get("vc_auto_service_issues"), "service", "state")
    return f"{len(rows)} 个自动启动服务未处于运行状态" if rows else "已读取的自动启动服务正在运行", rows


def _certificates(props, kind):
    days = _number(props.get(f"vc_{kind}_days_remaining"))
    rows = [[row["subject"] or "", row["issuer"] or "", row["not_after"] or "", _number(row["days_remaining"])]
            for row in props.get(f"vc_{kind}_certificates") or () if row["days_remaining"] <= props.get("certificate_warning_days", 90)]
    return f"已读取证书的最短剩余有效期为 {days} 天", rows


def _drs(props):
    rows = [[row["rule"], row["policy"], _list(row["vms"])] for row in props.get("drs_placement_issues") or ()]
    return f"{len(rows)} 条已启用的部署规则与当前主机位置不一致" if rows else "已读取的开机虚拟机满足部署规则", rows


def _vmcp(props):
    labels = [VMCP_RESPONSE[item] for item in props.get("ha_vmcp_missing_responses") or () if item in VMCP_RESPONSE]
    return ("缺少故障响应，" + _list(labels) if labels else "已配置两类共享存储故障响应",
            [[label] for label in labels])


def _dvs_member(props):
    rows = _row_values(props.get("dvs_member_issues"), "switch", "host", "status")
    return f"{len(rows)} 条交换机成员主机记录异常" if rows else "已读取的成员主机状态正常", rows


def _dvs_health(props):
    rows = [[str(row.get(key) or "") for key in ("switch", "host", "uplink", "portgroups", "vlans")]
            + [_number(row.get("switch_mtu")) if row.get("switch_mtu") is not None else "", row["problem"]]
            for row in props.get("dvs_health_issues") or ()]
    return f"已启用的健康检查发现 {len(rows)} 项不匹配" if rows else "已读取的健康检查结果正常", rows


def _guest_disk(props):
    minimum = _number(props.get("guest_disk_min_free_percent"))
    rows = [[row["partition"], _number(row["capacity_gb"]), _number(row["free_gb"]), _number(row["free_percent"])]
            for row in props.get("guest_disk_space_details") or () if row["free_percent"] < props.get("guest_disk_warning_percent", 10)]
    return f"已读取分区中，最低剩余空间比例为 {minimum}%", rows


OBSERVATIONS = {
    "VSL-HOST-003": _ntp,
    "VSL-HOST-028": _clock,
    "VSL-HOST-029": _dns,
    "VSL-HOST-024": _hardware,
    "VSL-NET-016": _service_uplinks,
    "VSL-NET-004": _vmkernel_config,
    "VSL-HOST-019": _nic_links,
    "VSL-DS-020": _vsan_health,
    "VSL-CL-006": _cluster_versions,
    "VSL-CL-007": _cluster_evc,
    "VSL-CL-017": _heartbeat,
    "VSL-HOST-030": _reboot,
    "VSL-VC-017": _backup,
    "VSL-VC-018": _partition,
    "VSL-VC-019": _services,
    "VSL-VC-020": lambda props: _certificates(props, "sts"),
    "VSL-VC-021": lambda props: _certificates(props, "trusted_root"),
    "VSL-CL-018": _drs,
    "VSL-CL-019": _vmcp,
    "VSL-NET-017": _dvs_member,
    "VSL-NET-018": _dvs_health,
    "VSL-VM-025": _guest_disk,
}


def maintenance_detail(rule_id, props, current_value):
    observe = OBSERVATIONS.get(rule_id)
    if observe is None:
        return None
    if rule_id == "VSL-HOST-019" and "physical_nic_uplink_down" not in props:
        return None
    if rule_id == "VSL-DS-020" and props.get("vsan_standard_health") is None:
        return None
    if current_value is None:
        return "本项检查资料不足", []
    summary, rows = observe(props)
    return summary or "本项检查资料不足", rows


def detail_rows(sources: Iterable[dict], headers: tuple[str, ...]) -> list[list[str]]:
    rows = []
    for source in sources:
        detail = source.get("observed_detail") or (source.get("evidence") or {}).get("observed_detail") or {}
        for row in detail.get("maintenance_rows") or ():
            if isinstance(row, (list, tuple)) and len(row) == len(headers):
                cells = [str(cell) if cell is not None else "" for cell in row]
                if cells not in rows:
                    rows.append(cells)
    return rows
