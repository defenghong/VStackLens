"""Checks retain the difference between missing, blocked and confirmed facts."""
from __future__ import annotations

from ..model import ACCESS, MODES, Disk, Finding, Host, Snapshot, size, supported_version

VXRAIL_GUIDANCE = "请使用 VxRail Manager 的换盘向导"
FAULT_STATES = {"failed", "pdl", "missing"}


def finding(code, title, ok, current, requirement, impact, remedy, *, review=False, detail=None):
    unknown = ok is None
    grade = "pass" if ok is True else "confirm" if review else "block"
    return Finding(code=code, title=title, grade=grade,
                   current="未读到" if current is None else str(current),
                   requirement=requirement, impact=impact, remedy=remedy,
                   unavailable=unknown, detail=detail or {})


def both_known(*values):
    return all(v is not None for v in values)


def unique_identity(host: Host, disk: Disk, *, vsan: bool = False) -> bool | None:
    if disk.conflicts:
        return False
    if host.disks is None or not disk.has_device_identity or (vsan and not disk.vsan_uuid):
        return None
    required = ["name", "device_uuid"]
    if disk.serial is not None:
        required.append("serial")
    if vsan:
        required.append("vsan_uuid")
    return all(sum(getattr(row, key) == getattr(disk, key) for row in host.disks) == 1 for key in required)


def locator_check(disk: Disk) -> Finding:
    return finding("DD-06", "定位目标",
        True if disk.locator_supported is True and disk.present and disk.locator_on is False else
        None if disk.locator_supported is None else False, disk.slot or disk.qualification_reason,
        "可定位或已用可靠替代方式核对目标", "避免拔错盘", "按盘位、序列号或带外界面人工定位，填写依据",
        review=True, detail={"identity": disk.identity(), "location": disk.location,
                             "locator_supported": disk.locator_supported})


def cluster_checks(s: Snapshot, host: Host, old: Disk | None, *, expected_sync: bool = False) -> list[Finding]:
    rows = []
    def add(*args, **kwargs):
        rows.append(finding(*args, **kwargs))

    add("DC-01", "vSAN 架构", s.architecture == "OSA" if s.vsan_enabled is True and s.architecture else
        False if s.vsan_enabled is False else None,
        "暂不支持 ESA" if s.architecture == "ESA" else s.architecture if s.vsan_enabled is not False else "vSAN 未启用",
        "已启用的 OSA", "本批只覆盖 OSA 容量盘", "确认已启用 vSAN 并使用受支持的 OSA 流程")
    add("DC-02", "VxRail", not s.vxrail if type(s.vxrail) is bool else None,
        VXRAIL_GUIDANCE if s.vxrail else "未识别到 VxRail" if s.vxrail is False else None,
        "普通 vSAN", "VxRail 换盘须保留厂商编排", VXRAIL_GUIDANCE if s.vxrail else "核实产品归属")
    topology_known = both_known(s.stretched, s.two_node, s.hosts)
    special = s.stretched is True or s.two_node is True or (s.hosts is not None and len(s.hosts) < 3)
    topology_text = "延伸集群" if s.stretched else "双节点或不足三个成员" if special else "常规集群" if topology_known else None
    add("DC-03", "集群拓扑", False if special else True if topology_known else None, topology_text,
        "常规集群且至少三个成员", "见证及故障域影响迁移和冗余", "使用适用的专项流程")
    versions = [s.vcenter_version, *(h.version for h in s.hosts or [])]
    all_versions = s.hosts is not None and all(versions)
    add("DC-04", "版本范围", all(map(supported_version, versions)) if all_versions else None,
        " / ".join(v or "未读到" for v in versions),
        "vCenter 与全部 ESXi 为 7.0 系列或 8.0 U3", "保证使用相同的接口契约", "核对库存版本及构建号")
    peers = [h for h in s.hosts or [] if h.id != host.id]
    peers_known = s.hosts is not None and all(both_known(h.connected, h.maintenance) and h.uuid for h in peers)
    ambiguous_hosts = s.hosts is not None and (len({h.id for h in s.hosts}) != len(s.hosts)
        or len({h.uuid for h in s.hosts if h.uuid}) != sum(bool(h.uuid) for h in s.hosts))
    known_bad = [h.name for h in peers if h.connected is False or h.maintenance is True]
    add("DC-05", "其他主机状态", False if known_bad or ambiguous_hosts else True if peers_known else None,
        "主机身份重复" if ambiguous_hosts else "、".join(known_bad) if known_bad else "均已连接且未维护" if peers_known else None,
        "其他主机全部在线且未维护", "避免同时减少可用故障域", "恢复其他主机并再次预检")

    color = s.health_color
    items = sorted((item.model_dump() for item in s.health or [] if item.status in {"red", "yellow"}),
                   key=lambda item: (item["id"], item["name"]))
    red = color == "red" or any(item["status"] == "red" for item in items)
    yellow = color == "yellow" or any(item["status"] == "yellow" for item in items)
    health_known = (s.health is not None and color in {"green", "red", "yellow"}
                    and all(item.status in {"green", "red", "yellow", "info", "skipped"} for item in s.health))
    add("DC-06", "vSAN 缓存健康", False if red or yellow else True if health_known else None,
        "／".join(f"{item['name']} {item['status']}" for item in items) or color,
        "红色阻断，逐项核对黄色", "健康异常可能影响换盘期间的数据可用性",
        "处理红项或核对并确认每项黄项", review=health_known and yellow and not red, detail={"items": items})
    sync_known = s.sync is not None and both_known(s.sync.objects, s.sync.bytes)
    sync_text = (f"{s.sync.objects} 个对象 / {size(s.sync.bytes)}" if sync_known else None)
    add("DC-07", "重新同步", (s.sync.idle or expected_sync) if sync_known else None, sync_text,
        "开始前无重新同步", "同步占用容量和带宽", "等同步完成后再次读取")

    deps = s.dependency(old)
    allowed_degradation = bool(old and old.state in FAULT_STATES and deps
                               and deps.without_healthy_copy == [] and deps.degraded_only_by_target is not None
                               and s.degraded_ids is not None and s.degraded == len(s.degraded_ids)
                               and set(s.degraded_ids) <= set(deps.degraded_only_by_target))
    objects_ok = (s.inaccessible == 0 and (s.degraded == 0 or allowed_degradation)
                  if both_known(s.inaccessible, s.degraded) else False if s.inaccessible else None)
    add("DC-08", "对象健康", objects_ok,
        f"不可访问 {s.inaccessible}，降级 {s.degraded}" + (
            f"（仅目标盘相关：{'、'.join(s.degraded_ids or [])}）" if allowed_degradation else ""),
        "无不可访问对象，降级仅限已核实的目标坏盘", "避免移除唯一健康组件",
        "核实受影响对象及其他健康组件，处理无关降级")
    policies = s.policy_noncompliant
    add("DC-09", "存储策略", (not policies) if policies is not None else None,
        ("、".join(policies) or "本次范围内无不合规项") if policies is not None else None,
        "核对不合规与读取范围", "冗余可能已低于策略要求", "确认策略影响或补足合规证据",
        review=True, detail={"items": sorted(policies) if policies is not None else None, "scope": s.policy_scope})
    add("DC-10", "网络分区", not s.partitioned if type(s.partitioned) is bool else None,
        "有分区" if s.partitioned else "未发现分区" if s.partitioned is False else None,
        "集群无分区", "跨节点对象可用性依赖网络连通", "恢复 vSAN 网络并重读支持的缓存健康项")
    vms = host.running_vms
    if vms is None:
        drs_ok = None
    elif not vms:
        drs_ok = True
    elif s.drs is None:
        drs_ok = None
    else:
        drs_ok = s.drs == "fullyAutomated" and host.vm_migration_possible is not False
    ha_review = drs_ok is True and (s.ha_enabled is None or
        (s.ha_enabled is True and s.ha_admission is not False))
    add("DC-12", "HA / DRS", False if ha_review else drs_ok,
        f"DRS {s.drs or '未读到'}，运行 VM {len(vms) if vms is not None else '未读到'}，"
        f"HA 准入 {s.ha_admission if s.ha_admission is not None else '未读到'}",
        "开机 VM 可迁走，核对 HA 准入", "VM 或 HA 可能阻止进入维护",
        "DRS 非全自动时请先人工迁移开机 VM，核对 HA 准入限制", review=ha_review,
        detail={"drs": s.drs, "ha_enabled": s.ha_enabled, "ha_admission": s.ha_admission, "vms": sorted(vms) if vms is not None else None})
    return rows


def migration_check(s: Snapshot, host: Host, mode: str | None) -> Finding:
    estimate = host.estimates.get(mode)
    if mode not in MODES or estimate is None:
        return finding("DC-11", "迁移预估", None, None, "读取所选方式的预估",
                       "无法判断可用空间和对象影响", "读取匹配目标主机与迁移方式的预估")
    if s.origin == "live":
        usable = (estimate.feasible is True and both_known(
            estimate.bytes_to_move, estimate.free_after, s.capacity_total, s.capacity_free)
            and estimate.free_after <= s.capacity_free <= s.capacity_total)
        details_missing = not both_known(estimate.below_reserve, estimate.degraded, estimate.single_copy)
        review = usable and (details_missing or estimate.below_reserve is True or estimate.result_status == "yellow")
        known = estimate.feasible is False or usable and not details_missing
        return finding("DC-11", "迁移预估", False if estimate.feasible is False else
                       (usable and not review) if known else None,
                       estimate.reason or f"预计迁移 {size(estimate.bytes_to_move)}，剩余 {size(estimate.free_after)}",
                       "可行性与关键容量必须读到，已知风险和缺项逐项核对",
                       "剩余空间和对象降级影响进入维护和数据可用性",
                       "补足关键读数，具名核对预留和对象风险", review=review,
                       detail={"mode": mode, "estimate": estimate.risk})
    usable = (estimate.feasible is True and both_known(
        estimate.bytes_to_move, estimate.free_after, estimate.below_reserve, estimate.degraded, estimate.single_copy,
        s.capacity_total, s.capacity_free) and estimate.free_after <= s.capacity_free <= s.capacity_total)
    reserve = bool(usable and estimate.below_reserve)
    known = estimate.feasible is False or usable
    return finding("DC-11", "迁移预估", (usable and not reserve) if known else None,
                   estimate.reason or f"预计迁移 {size(estimate.bytes_to_move)}，剩余 {size(estimate.free_after)}",
                   "数据迁移可完成，剩余空间符合预留", "可用故障域或空间不足会卡住维护",
                   "先腾出资源或改选可行方式，低于预留需人工确认",
                   review=reserve, detail={"mode": mode, "estimate": estimate.risk})


def precheck(s: Snapshot, host_id: str, disk_name: str, migration: str | None = None) -> list[Finding]:
    host = s.host(host_id)
    disk = host.disk(disk_name) if host else None
    if not host:
        return [finding("DP-02", "目标身份", None, None, "唯一主机与指定磁盘", "不能锁定操作范围", "重新读取并选择目标")]
    rows = cluster_checks(s, host, disk)
    if migration is not None:
        rows.append(migration_check(s, host, migration))
    def add(*args, **kwargs):
        rows.append(finding(*args, **kwargs))

    known = both_known(host.connected, host.lockdown, host.maintenance)
    add("DH-01", "连接与锁定", host.connected and host.lockdown == "lockdownDisabled" if known else None,
        f"{'已连接' if host.connected else '连接未知或未连通'} / {host.lockdown or '锁定模式未读到'}",
        "主机已连接且无锁定限制", "无法保证读回能与目标一致", "核对目标连接与锁定策略")
    existing_mode_ok = host.maintenance_mode in MODES
    add("DH-02", "已有维护状态", True if host.maintenance is False else False if host.maintenance is True and existing_mode_ok else None,
        ("已维护，实际方式 " + MODES.get(host.maintenance_mode, "未读到")) if host.maintenance else "未维护" if known else None,
        "已有维护必须核对来源、原因及实际迁移方式", "不能把已有维护据为本次执行",
        "填写进入维护的人及原因，沿用实际方式；无法核实则停止",
        review=host.maintenance is True and existing_mode_ok, detail={"mode": host.maintenance_mode})
    vms = host.running_vms
    possible = True if vms == [] else host.vm_migration_possible
    add("DH-03", "运行虚拟机", possible if vms is not None else None,
        f"{len(vms)} 台 · " + ("、".join(vms) or "无开机 VM") if vms is not None else None,
        "确认开机 VM 可迁移", "运行 VM 可能阻止进入维护", "核对并按需人工迁移 VM",
        review=vms is not None and possible is None, detail={"vms": sorted(vms) if vms is not None else None})
    if not disk:
        add("DD-04", "目标盘身份", None, None, "本主机唯一设备", "可能选中错误盘", "核对 NAA、UUID 和序列号")
        return rows
    group = host.group(disk.group_id)
    remaining = [name for name in group.members if name != disk.name] if group else None
    member_ok = (len(set(group.members)) == len(group.members) and disk.name in group.members and group.cache not in group.members
                 and group.mounted is True and bool(remaining)) if group else None
    add("DD-01", "目标盘角色", disk.role == "capacity" if disk.role else None,
        "这一期不支持换缓存盘" if disk.role == "cache" else disk.role, "仅容量盘",
        "移出缓存盘会影响整组", "选择容量盘")
    add("DD-02", "原磁盘组成员", member_ok,
        ("移出最后一块容量盘等于拆组，这一期不支持" if not remaining else f"组 {group.id}，含目标共 {len(group.members)} 块容量盘") if group else None,
        "已挂载，含目标至少两块容量盘", "移出单盘后需保留原组及原缓存盘", "核对完整成员关系或改用整组流程")
    efficiency = group.efficiency if group else None
    add("DD-03", "原组空间效率", efficiency != "dedup_compression" if efficiency is not None else None,
        "去重压缩的磁盘组换容量盘要整组移出，这一期不支持" if efficiency == "dedup_compression" else efficiency,
        "实际磁盘组未开启去重压缩", "去重压缩组不能单盘移出", "核对组级数据效率，使用适用流程")
    ids_ok = unique_identity(host, disk, vsan=True)
    if ids_ok and group:
        accounted = [host.disk(name) for name in [group.cache, *group.members]]
        ids_ok = all(d is not None and unique_identity(host, d, vsan=True) is True
                     and d.capacity is not None and d.media is not None and d.group_id == group.id
                     and d.role == ("cache" if index == 0 else "capacity") for index, d in enumerate(accounted))
    add("DD-04", "设备身份", ids_ok,
        " / ".join(value for value in disk.identity().values() if value) if disk.has_device_identity else None,
        "设备名、SCSI/vSAN UUID 及组成员唯一，可用序列号一致", "错误身份可能误操作其他盘", "按 SDK 与现场标识核实设备")
    known_disk = ((disk.state == "healthy" and disk.present is True) or
                  (disk.state in {"failed", "pdl"} and disk.present is True) or
                  (disk.state == "missing" and disk.present is False))
    add("DD-05", "旧盘状态", True if known_disk else None,
        "计划内更换" if disk.state == "healthy" else "坏盘更换" if known_disk else disk.state,
        "明确健康、故障、PDL 或已消失", "决定坏盘依赖核对范围", "读取运行状态和磁盘组映射")
    rows.append(locator_check(disk))
    if disk.state in FAULT_STATES:
        dep = s.dependency(disk)
        affected = dep.without_healthy_copy if dep else None
        add("DD-07", "坏盘唯一依赖", not affected if affected is not None else None,
            ("仅依赖目标盘：" + "、".join(affected)) if affected else "无对象只依赖本盘" if affected == [] else None,
            "每个相关组件在别处有健康副本或已重建", "否则移出可能让对象无法访问",
            "取得绑定目标 vSAN UUID 的完整组件副本证据", detail={"affected": affected, "source": dep.source if dep else None})
    add("DP-02", "方案目标与自动认领", bool(s.instance_uuid and host.uuid and group and group.all_flash is not None)
        and (host.auto_claim is False) if host.auto_claim is not None else None,
        f"{host.name} / {disk.name} / {group.id if group else '组未读到'} / 自动认领 {host.auto_claim}",
        "环境与组已锁定，自动认领明确关闭", "避免插入后候选盘被自动分配或目标漂移",
        "核对 vCenter UUID、组标识和自动认领配置")
    if migration is not None:
        same_mode = host.maintenance is not True or host.maintenance_mode == migration
        timer_known = migration != ACCESS or s.repair_delay_minutes is not None
        add("DP-01", "指定迁移方式", migration in MODES and same_mode and timer_known,
            MODES.get(migration), "明确选择并确认，已有维护沿用实际方式，确保可访问时取得修复延迟",
            "迁移方式决定冗余及计时", "核对实际方式及集群修复延迟")
    return rows


def new_disk_checks(s: Snapshot, host: Host, old: Disk, group, candidates: list[Disk],
                    disk: Disk | None, *, selected: bool) -> list[Finding]:
    rows = [finding("DN-01", "新盘所在主机及身份",
                    unique_identity(host, disk) if disk and disk.present is True
                    and not disk.shares_identifier(old)
                    else False if disk or candidates else None,
                    disk.name if disk else None, "本目标主机的新盘，身份和旧盘不同",
                    "不能认领其他主机或旧盘", "核对完整盘点及标识"),
            finding("DN-02", "新出现的候选", bool(disk and (len(candidates) == 1 or selected)),
                    f"{len(candidates)} 块，" + "、".join(d.name or "标识未读到" for d in candidates),
                    "唯一候选或工程师明确核验其中一块", "避免自动采用第一块盘", "在目标主机候选中按序列号选定并核对")]
    if not disk:
        return rows
    expected_media = ("ssd" if group.all_flash else "hdd") if group and group.all_flash is not None else None
    capacity_ok = (disk.capacity >= old.capacity and disk.media == expected_media
                   if both_known(old.capacity, disk.capacity, disk.media, expected_media) else None)
    rows += [
        finding("DN-03", "容量及介质", capacity_ok, f"{size(disk.capacity)} / {disk.media or '未读到'}",
                f"容量 ≥ {size(old.capacity)}，介质 {expected_media}", "过小或介质不符会改变磁盘组设计", "更换合适备件"),
        finding("DN-04", "新盘占用", False if disk.group_id or disk.role or disk.occupied is True
                else True if disk.occupied is False and not disk.vsan_uuid else None, "、".join(disk.usage or []) or
                ("已排除" if disk.occupied is False else None), "无 VMFS、系统盘、vSAN 或其他占用",
                "不得覆盖其他存储用途", "核对完整用途，受保护磁盘需在软件外处理"),
        finding("DN-05", "分区", disk.partitions == [] if disk.partitions is not None else None,
                "、".join(f"#{p.number} {p.kind}（{p.start_sector}–{p.end_sector}）" for p in disk.partitions or [])
                or ("无分区" if disk.partitions == [] else None), "无分区或确认清理该盘所示分区",
                "清理会移除新盘上的分区信息", "查看分区摘要并单独确认", review=bool(disk.partitions),
                detail={"partitions": [p.model_dump() for p in disk.partitions] if disk.partitions is not None else None}),
    ]
    partitions_only = bool(disk.partitions and disk.qualification == "ineligible_partitions")
    ineligible = disk.qualification in {"ineligible", "inUse", "ineligible_partitions"}
    eligible = disk.eligible is True and not ineligible
    slot = disk.slot
    hcl = disk.hcl_supported
    valid = (eligible or partitions_only) and hcl is True and bool(slot)
    review = eligible and hcl is not False and (hcl is None or not slot)
    unknown = disk.eligible is None and not ineligible and hcl is not False
    hcl_text = {True: "兼容", False: "不兼容", None: "未读到"}[hcl]
    rows.append(finding("DN-06", "vSAN 资格 / HCL / 盘位",
                        True if valid else None if review or unknown else False,
                        f"资格 {disk.qualification or '未读到'}，HCL {hcl_text}，盘位 {slot or '未读到'}",
                        "vSAN 资格可用，SDK 无法核实 HCL 或盘位时需具名确认",
                        "SDK 资格不能证明兼容性，已有分区也不等于坏盘",
                        "人工核对 HCL 兼容性与现场位置，清理分区后重新查 vSAN 资格",
                        review=review, detail={"reason": disk.qualification_reason}))
    return rows
