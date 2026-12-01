"""C-01..17 / H-01..16. Grading follows the supplied batch-one policy."""
from __future__ import annotations

from datetime import UTC, datetime
import ipaddress
import re
from typing import Any

from ..model import Finding, Snapshot, ordered

META = {
    "C-01": ("集群类型", "启用 vSAN 的普通 OSA 集群，非 VxRail、延伸或双节点", "不同架构需要不同扩容流程", "VxRail 使用 VxRail Manager 扩节点；延伸／双节点由工程师规划见证及故障域；ESA 不在本批范围。"),
    "C-02": ("版本范围", "vCenter 和所有节点均为 7.0 或 8.0（至 U3）", "超范围版本没有适配", "vSphere Client → 主机 → 摘要核对版本；软件更新由客户单独安排。"),
    "C-03": ("主机状态", "所有节点连接正常；维护模式需确认", "失联或维护会降低可用资源及冗余", "集群 → 主机检查连接；修复失联，核实维护窗口后重新检查。"),
    "C-04": ("vSAN 健康", "除 HCL 数据库过期外无红色项，缓存不超过 24 小时；HCL 过期需确认", "已有健康问题可能影响扩容", "集群 → 监控 → vSAN → Skyline Health，处理问题并手动点“重新测试”；再回本模块读取缓存。"),
    "C-05": ("网络分区", "不存在 vSAN 网络分区", "分区可能造成对象不可访问", "集群 → 监控 → vSAN → Skyline Health → 网络，检查 vSAN VMkernel、VLAN、MTU 和物理链路。"),
    "C-06": ("对象健康", "没有不可访问、降低可用性或等待修复的对象", "带故障扩容可能进一步降低数据可用性", "集群 → 监控 → vSAN → 虚拟对象，先处理不健康对象。"),
    "C-07": ("重同步", "当前没有正在重同步的对象", "扩容可能叠加同步负载", "集群 → 监控 → vSAN → 正在重新同步的对象，等待完成后重新检查。"),
    "C-08": ("磁盘故障", "没有故障盘、永久设备丢失或不健康磁盘组", "已有故障可能影响冗余及新容量使用", "集群 → 配置 → vSAN → 磁盘管理，先处理故障磁盘和磁盘组。"),
    "C-09": ("容量", "显示当前使用率；达到 80% 需确认", "扩容后可能再平衡并占用网络带宽", "集群 → 监控 → vSAN → 容量，核实业务时段和剩余空间。"),
    "C-10": ("EVC", "显示 EVC 基线；未开 EVC 且 CPU 代数不同需确认", "虚拟机热迁移可能受限", "集群 → 配置 → VMware EVC，评估 CPU 和迁移兼容性，勿直接修改现网。"),
    "C-11": ("vLCM 单一映像", "识别集群是否使用单一映像", "新主机加入后可能软件不合规", "集群 → 更新 → 映像，核对新主机版本、驱动及附加组件。"),
    "C-12": ("加密与数据服务", "加密时密钥服务器正常；加密和数据效率设置需确认", "新节点必须获取密钥并满足全闪要求", "vCenter → 配置 → 密钥提供程序；集群 → 配置 → vSAN → 服务，先处理密钥连接异常。"),
    "C-13": ("vSAN 许可", "当前分配许可足以增加新节点；90 天内到期或评估需确认", "容量不足或授权到期会影响扩容", "菜单 → 管理 → 许可 → 资产 → vSAN 集群，核对当前分配与可用量。"),
    "C-14": ("HA 配置", "核实集群及节点 HA 配置问题", "HA 问题可能影响故障恢复", "集群 → 配置 → vSphere 可用性，查看配置问题并由客户处理。"),
    "C-15": ("活动告警", "核实集群和节点的红色告警", "现有严重告警可能影响扩容窗口", "集群／主机 → 监控 → 问题和告警 → 已触发的告警，核实原因后处理。"),
    "C-16": ("磁盘自动认领", "确认自动认领是否与磁盘规划一致", "加入集群后可能自动认领所有可用盘", "集群 → 配置 → vSAN → 磁盘管理，核实自动认领行为与选盘范围。"),
    "C-17": ("故障域", "存在故障域时为新主机指定归属", "放置位置影响策略容错布局", "集群 → 配置 → vSAN → 故障域，在磁盘规划页选择归属。"),
    "H-01": ("新主机连接", "管理接口可达且账号有读取权限", "读取失败无法核实新主机状态", "核对管理 IP、root 密码、443 端口及账号权限；不自动开启 SSH。"),
    "H-02": ("管理归属", "未被其他 vCenter 管理；本 vCenter 空闲主机需确认", "错误归属可能影响已有业务", "主机 → 摘要核对管理服务器及位置；其他 vCenter 或带虚拟机的其他集群请客户先处理。"),
    "H-03": ("新主机版本", "7.0～8.0 U3；与集群大版本一致且不高于 vCenter", "版本不兼容可能无法加入", "主机 → 摘要核对版本和 Build；版本调整由客户单独完成。"),
    "H-04": ("已有 vSAN 归属", "新主机未启用 vSAN 且不属于旧 vSAN 集群", "旧归属可能和目标集群冲突", "ESXi Host Client → 存储，核对旧 vSAN 归属；请客户按原集群安全移除流程处理。"),
    "H-05": ("CPU 与 EVC", "CPU 厂商一致并满足集群 EVC", "不兼容会阻止加入或热迁移", "集群 → 配置 → VMware EVC 核对基线；判断不了时需确认，第 2 批由 vCenter 再校验。"),
    "H-06": ("锁定模式", "新主机未开启锁定模式", "锁定模式可能阻止接管", "ESXi Host Client → 管理 → 安全和用户 → 锁定模式，由客户关闭后重查。"),
    "H-07": ("网卡", "有足够链路正常的可用上联", "链路数量不足无法完成网络规划", "主机 → 配置 → 网络 → 物理适配器，检查接线、链路、速率及网卡驱动。"),
    "H-08": ("存储控制器", "核对 HBA 型号、驱动与固件", "不同控制器组合需要核实兼容性", "主机 → 配置 → 存储适配器，核对厂商兼容清单；不自动升级驱动或固件。"),
    "H-09": ("可用磁盘", "可用 SSD 缓存盘及容量盘；全闪／混合与集群一致", "不合格磁盘无法创建磁盘组", "集群 → 配置 → vSAN → 磁盘管理查看资格；需清理的磁盘在人工步骤中逐块确认。"),
    "H-10": ("时间与 NTP", "NTP 已配置并运行；与 vCenter 相差不超过 60 秒", "时钟差影响认证与集群服务", "ESXi Host Client → 管理 → 系统 → 时间和日期；第 2 批按方案配置 NTP。"),
    "H-11": ("DNS 与主机名", "核对新主机当前名称和域名", "缺少有效的当前名称或域名会影响主机识别", "在地址规划页核对主机名和域名，在前置准备确认页核实 DNS 记录。"),
    "H-12": ("已有虚拟机", "核实新主机上的全部虚拟机", "本地或关机虚拟机也可能受配置影响", "ESXi Host Client → 虚拟机，逐台核实用途和迁移安排。"),
    "H-13": ("vDS 版本", "目标 vDS 版本不高于新主机 ESXi 版本", "不兼容的主机不能加入 vDS", "网络 → 目标 vDS → 配置 → 属性，核对版本；调整方案后重查。"),
    "H-14": ("ESXi 许可", "库存中有足够且版本适用的 ESXi 许可", "许可不足不能完成分配", "菜单 → 管理 → 许可 → 许可证，客户导入许可后点重新读取。"),
    "H-15": ("管理网络", "新主机管理网与现有节点网段一致，差异需确认", "异网段需要核实路由可达性", "ESXi Host Client → 网络 → VMkernel 网卡，核对管理 IP 与路由；本模块不自动迁移管理网络。"),
    "H-16": ("硬件配置", "核对型号、CPU 与内存差异", "异构节点可能产生性能与容量不均衡", "主机 → 摘要 → 硬件，确认差异符合本次扩容计划。"),
}


def version(value: Any) -> tuple[int, int, int] | None:
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[a-z]|\.\d+)*", str(value or "").strip(), re.IGNORECASE)
    return tuple(int(x or 0) for x in match.groups()) if match else None


def supported(value: Any) -> bool:
    v = version(value)
    return bool(v and v[0] in (7, 8) and v[1] == 0 and v[2] <= 3)


def dt(value: Any) -> datetime | None:
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.replace(tzinfo=UTC) if result.tzinfo is None else result.astimezone(UTC)
    except (ValueError, TypeError):
        return None


def size(value: Any) -> str:
    if value is None:
        return "未能读取"
    return f"{float(value) / 1024**4:.2f} TB" if float(value) >= 1024**4 else f"{float(value) / 1024**3:.1f} GB"


def hosts(snapshot: Snapshot) -> list[str]:
    return snapshot.get("cluster.host_ids", [])


class Rules:
    def __init__(self, snapshot: Snapshot):
        self.s = snapshot
        self.items: list[Finding] = []

    def add(self, code: str, keys: list[str], current: str, *, block: bool = False, confirm: bool = False,
            unknown: bool = False, critical: bool = False) -> None:
        missing = [k for k in keys if not self.s.known(k)]
        unknown = bool(unknown or missing)
        grade = "block" if block or unknown and critical else "confirm" if confirm or unknown else "pass"
        if missing:
            current += "；未能检查：" + "、".join(missing)
        if unknown and not missing:
            current += "；部分字段未能检查"
        title, requirement, impact, remedy = META[code]
        self.items.append(Finding(code, title, grade, current.strip("；"), requirement, impact, remedy,
                                  self.s.get("cluster.identity", {}).get("name", "") if code.startswith("C") else self.s.origin.get("new_host", ""),
                                  unknown, self.s.evidence(keys)))


def license_cost(license_row: dict, hardware: dict, *, already_assigned: bool = False) -> int | None:
    if already_assigned:
        return 0
    unit = str(license_row.get("unit", "")).lower()
    raw = hardware.get("cpu_packages") if unit == "cpu" else hardware.get("cpu_cores") if unit == "core" else None
    return int(raw) if isinstance(raw, (int, float)) and raw > 0 else None


def license_version_matches(license_row: dict, hardware: dict) -> bool | None:
    lv, hv = version(license_row.get("version")), version(hardware.get("version"))
    return lv[0] == hv[0] if lv and hv else None


def vendor_name(value: Any) -> str:
    text = str(value or "").lower()
    return "intel" if "intel" in text else "amd" if "amd" in text else text


def driver_signature(rows: list[dict] | None) -> list[tuple]:
    # Local vmnic/vmhba names and list ordering are not driver differences.
    return sorted((tuple(str(row.get(k) or "") for k in ("model", "driver", "firmware")) for row in rows or []))


def usable_disk(disk: dict) -> bool:
    return (disk.get("eligible") is True and disk.get("ssd") in (True, False)
            and all(disk.get(k) is False for k in ("boot", "partitions", "vmfs", "claimed")))


def entitlement(license_row: dict | None, hardware: dict, assigned: bool = False) -> tuple[bool | None, str, bool]:
    if not license_row:
        return None, "未取得可核实的许可分配及计量信息", False
    cost = license_cost(license_row, hardware, already_assigned=assigned)
    remaining = license_row.get("remaining")
    if license_row.get("capacity_known") is False or license_row.get("total") == 0:
        remaining = None
    sufficient = True if assigned else remaining >= cost if cost is not None and isinstance(remaining, (int, float)) and remaining >= 0 else None
    expiry = dt(license_row.get("expires_at"))
    expiring = bool(expiry and (expiry - datetime.now(UTC)).days <= 90 or license_row.get("evaluation"))
    text = f"{license_row.get('name', '许可')}；计量 {license_row.get('unit', '未能读取')}；总量 {license_row.get('total', '未能读取')}；已用 {license_row.get('used', '未能读取')}；剩余 {remaining if remaining is not None else '未能读取'}；本次需要 {cost if cost is not None else '未能读取'}"
    if expiry:
        text += f"；到期 {expiry.date()}"
    elif not license_row.get("expiry_known"):
        text += "；到期信息未能检查"
    if license_row.get("evaluation"):
        text += "；评估许可"
    if license_row.get("capacity_note"):
        text += "；" + str(license_row["capacity_note"])
    if remaining is None and not assigned:
        text += "；许可剩余量读不到，请在 vCenter 许可页核实"
    return sufficient, text, expiring


def _license_identity(row: dict) -> tuple[str, str, str]:
    return tuple(str(v or "").strip().casefold() for v in (row.get("name"), row.get("version"), row.get("edition_key") or row.get("edition") or row.get("name")))


def existing_esxi_licenses(s: Snapshot) -> tuple[list[dict], bool]:
    """Only exact entity assignment evidence establishes the reference edition."""
    rows = []
    complete = True
    for host_id in hosts(s):
        row = s.get(f"host.{host_id}.esxi_license")
        if not row:
            row = next((r for r in s.get("vc.licenses", []) if host_id in r.get("existing_host_ids", [])), None)
        if row and row.get("name") and row.get("version"):
            rows.append(row)
        else:
            complete = False
    return rows, complete and bool(hosts(s))


def assigned_esxi_license_id(s: Snapshot) -> str:
    """Exact candidate assignment evidence only; never infer from used counts."""
    ownership = s.get("new.ownership", {})
    if ownership.get("owner") != "this":
        return ""
    if ownership.get("esxi_license_id"):
        return str(ownership["esxi_license_id"])
    host_id = ownership.get("inventory_host_id")
    for key in ("new.esxi_license", f"host.{host_id}.esxi_license" if host_id else ""):
        row = s.get(key, {})
        if row.get("assigned") is False or row.get("entity_id") and row.get("entity_id") != host_id:
            continue
        if row.get("id") and row.get("product") == "esxi":
            return str(row["id"])
    if host_id:
        matches = [row for row in s.get("vc.licenses", []) if row.get("product") == "esxi" and host_id in row.get("assigned_entity_ids", [])]
        if len(matches) == 1:
            return str(matches[0]["id"])
    return ""


def assess_health(health: dict) -> dict:
    """Shared precheck/step-13 policy. Only the exact HCL DB test is exempt."""
    tests = health.get("tests", [])
    hcl_ids = {"hcldbuptodate", "com.vmware.vsan.health.test.hcldbuptodate"}
    hcl = [test for test in tests if str(test.get("id", "")).casefold() in hcl_ids and test.get("status") in ("red", "yellow")]
    reds = [test for test in tests if test.get("status") == "red" and str(test.get("id", "")).casefold() not in hcl_ids]
    confirms = [test for test in tests if test.get("status") == "yellow" or test in hcl]
    unexplained_red = health.get("overall") == "red" and not any(test.get("status") == "red" for test in tests)
    unknown = not tests or any(test.get("status") not in {"green", "yellow", "red", "skipped", "info"} for test in tests)
    message = f"红色阻断 {len(reds)} 项：{'、'.join(str(t.get('name') or t.get('id')) for t in reds) or '无'}；需确认健康项 {len(confirms)} 项：{'、'.join(str(t.get('name') or t.get('id')) for t in confirms) or '无'}"
    if hcl:
        message += "；HCL 数据库过期，断网环境常见，不影响扩容；建议之后更新 HCL 数据库"
    if unexplained_red:
        message += "；整体健康为红色，缺少能解释该状态的具体检查项"
    return {"blocked": bool(reds or unexplained_red), "confirm": bool(confirms or health.get("overall") == "yellow"), "unknown": bool(unknown),
            "blocking_tests": reds, "confirmation_tests": confirms, "hcl_outdated": bool(hcl), "message": message}


def license_feature(row: dict, feature: str) -> bool | None:
    aliases = {"vds": {"vds", "dvs", "dvswitch", "distributedvirtualswitch", "vspheredistributedswitch", "vnetworkdistributedvirtualswitch"},
               "ha": {"ha", "vsphereha", "highavailability"}, "drs": {"drs", "vspheredrs", "distributedresourcescheduler"}}
    features = row.get("features")
    if features is None or row.get("feature_info_known") is False:
        return None
    normalize = lambda value: re.sub(r"[^a-z]", "", str(value).casefold())
    names = aliases.get(feature, {feature})
    if isinstance(features, dict):
        for key, value in features.items():
            if normalize(key) in names:
                if isinstance(value, bool):
                    return value
                if str(value).lower() in ("true", "1", "yes", "enabled"):
                    return True
                if str(value).lower() in ("false", "0", "no", "disabled"):
                    return False
                return None
        return False if row.get("feature_info_known") is True else None
    if isinstance(features, list):
        return bool({normalize(value) for value in features} & names)
    return None


def assess_esxi_license(s: Snapshot, row: dict | None, template: dict) -> dict:
    hardware = s.get("new.identity", {})
    assigned = bool(row and row.get("id") == assigned_esxi_license_id(s))
    sufficient, text, expiring = entitlement(row, hardware, assigned)
    references, reference_known = existing_esxi_licenses(s)
    identity = _license_identity(row or {})
    matching = sum(identity == _license_identity(reference) for reference in references)
    required = []
    if any(sw.get("type") == "vds" for sw in template.get("switches", [])) or any(v.get("switch_type") == "vds" for v in template.get("vmks", [])):
        required.append("vds")
    settings = s.get("cluster.settings", {})
    required += [feature for feature in ("ha", "drs") if settings.get(feature + "_enabled") is True]
    capabilities = {feature: license_feature(row or {}, feature) for feature in required}
    missing_features = [feature for feature, available in capabilities.items() if available is False]
    unknown_features = [feature for feature, available in capabilities.items() if available is None]
    if references:
        text += f"；和现有 {matching}/{len(references)} 台节点的许可名称／版本版次一致"
        if matching < len(references):
            text += "；现有节点在用：" + "、".join(sorted({" / ".join(_license_identity(ref)) for ref in references}))
    else:
        text += "；现有节点分配许可未能检查"
    if missing_features:
        text += "；所选许可明确不含现有配置所需功能：" + "、".join(missing_features)
    if unknown_features:
        text += "；未能核实许可功能：" + "、".join(unknown_features)
    compatible = license_version_matches(row, hardware) if row else None
    assigned_same = bool(assigned and reference_known and matching == len(references) and compatible is True and not missing_features)
    same_candidate = bool(row and reference_known and matching == len(references) and compatible is True)
    capacity_unconfirmed = bool(row and sufficient is None and license_cost(row, hardware) is not None)
    unknown = False if assigned_same or same_candidate and capacity_unconfirmed else sufficient is None or not reference_known or bool(unknown_features) or compatible is None or bool(row and not row.get("expiry_known"))
    if assigned_same:
        text = "已分配相同许可，本次无需新增许可占用；" + text
        expiring = False
    return {"sufficient": sufficient, "text": text, "expiring": expiring, "matching": matching,
            "different": bool(references and matching < len(references)), "unknown": unknown,
            "blocked": sufficient is False or compatible is False or bool(missing_features),
            "missing_features": missing_features, "assigned_same": assigned_same, "capacity_unconfirmed": capacity_unconfirmed}


def select_esxi_license(s: Snapshot, template: dict) -> dict | None:
    hardware = s.get("new.identity", {})
    candidates = []
    for row in s.get("vc.licenses", []):
        if row.get("product") != "esxi" or license_version_matches(row, hardware) is False:
            continue
        assessment = assess_esxi_license(s, row, template)
        if assessment["sufficient"] is True or assessment["sufficient"] is None and assessment["matching"] > 0:
            candidates.append((row, assessment))
    if not candidates:
        return None
    candidates.sort(key=lambda pair: (bool(pair[1]["missing_features"]), not pair[1]["assigned_same"], -pair[1]["matching"], pair[1]["unknown"], pair[1]["expiring"], str(pair[0].get("id"))))
    return candidates[0][0]


def cluster_checks(s: Snapshot) -> list[Finding]:
    r = Rules(s)
    identity = s.get("cluster.identity", {})
    type_fields = ("vsan_enabled", "vxrail", "stretched", "two_node", "esa")
    reasons = [name for field, name in (("vxrail", "VxRail"), ("stretched", "延伸集群"), ("two_node", "双节点"), ("esa", "ESA")) if identity.get(field)]
    if identity.get("vsan_enabled") is False:
        reasons.append("未启用 vSAN")
    r.add("C-01", ["cluster.identity"], "本工具不支持这类集群：" + "、".join(reasons) if reasons else "普通 vSAN OSA 集群",
          block=bool(reasons), unknown=any(identity.get(k) is None for k in type_fields), critical=True)
    ids = hosts(s)
    host_rows = [s.get(f"host.{h}.identity", {}) for h in ids]
    vc = s.get("vc.about", {})
    versions = [vc.get("version"), *(h.get("version") for h in host_rows)]
    builds = {h.get("build") for h in host_rows if h.get("build")}
    r.add("C-02", ["vc.about", "cluster.host_ids", *(f"host.{h}.identity" for h in ids)],
          f"vCenter {vc.get('version', '未能读取')}；节点 " + "、".join(f"{h.get('name')} {h.get('version')} Build {h.get('build')}" for h in host_rows),
          block=any(v is not None and not supported(v) for v in versions), confirm=len(builds) > 1,
          unknown=not ids or any(v is None for v in versions) or any(not h.get("build") for h in host_rows), critical=True)
    states = [s.get(f"host.{h}.runtime", {}) for h in ids]
    r.add("C-03", ["cluster.host_ids", *(f"host.{h}.runtime" for h in ids)],
          "；".join(f"{h}: {v.get('connection_state', '未能读取')}，维护模式 {v.get('maintenance', '未能读取')}" for h, v in zip(ids, states)),
          block=any(v.get("connection_state") not in (None, "connected") for v in states),
          confirm=any(v.get("maintenance") for v in states), unknown=not ids or any(v.get("connection_state") is None or v.get("maintenance") is None for v in states))
    health = s.get("cluster.health", {})
    tests = health.get("tests", [])
    health_state = assess_health(health)
    stamp = dt(health.get("generated_at"))
    stale = bool(stamp and (datetime.now(UTC) - stamp).total_seconds() > 86400)
    r.add("C-04", ["cluster.health"], f"缓存生成时间 {health.get('generated_at', '未能读取')}；" + health_state["message"] + ("；缓存已超过 24 小时" if stale else ""),
          block=health_state["blocked"], confirm=health_state["confirm"] or stale,
          unknown=health_state["unknown"] or stamp is None)
    partition = s.get("cluster.partition", {})
    r.add("C-05", ["cluster.partition"], "存在网络分区" if partition.get("partitioned") else "未发现网络分区",
          block=partition.get("partitioned") is True, unknown=partition.get("partitioned") is None)
    categories = s.get("cluster.objects", {}).get("categories")
    bad = {k: n for k, n in (categories or {}).items() if k not in ("healthy", "健康") and n}
    r.add("C-06", ["cluster.objects"], "对象类别：" + "、".join(f"{k} {n} 个" for k, n in (categories or {}).items()), block=bool(bad), unknown=categories is None)
    sync = s.get("cluster.resync", {})
    r.add("C-07", ["cluster.resync"], f"重同步 {sync.get('count', '未能读取')} 个对象；剩余 {size(sync.get('bytes'))}；预计 {sync.get('eta_seconds', '未能读取')} 秒",
          block=bool(sync.get("count", 0) or sync.get("bytes", 0)), unknown=sync.get("count") is None or sync.get("bytes") is None)
    disk_issues = s.get("cluster.disks", {}).get("issues")
    r.add("C-08", ["cluster.disks"], "磁盘问题：" + ("、".join(str(x) for x in disk_issues) if disk_issues else "无"), block=bool(disk_issues), unknown=disk_issues is None)
    capacity = s.get("cluster.capacity", {})
    used = capacity.get("used_percent")
    r.add("C-09", ["cluster.capacity"], f"裸容量 {size(capacity.get('total_bytes'))}；使用率 {used if used is not None else '未能读取'}%" + ("；扩容后会触发数据再平衡，会占用网络带宽" if used is not None and used >= 80 else ""),
          confirm=used is not None and used >= 80, unknown=used is None)
    settings = s.get("cluster.settings", {})
    new = s.get("new.identity", {})
    cpu_models = {h.get("cpu_model") for h in host_rows}
    evc = settings.get("evc")
    r.add("C-10", ["cluster.settings", *(f"host.{h}.identity" for h in ids)] + (["new.identity"] if not evc else []), f"EVC 基线：{evc or '未开启'}；现有 CPU：{'、'.join(str(x) for x in cpu_models)}",
          confirm=not evc and bool(new.get("cpu_model") and new["cpu_model"] not in cpu_models), unknown="evc" not in settings or bool(not evc and (not new.get("cpu_model") or None in cpu_models)))
    vlcm = s.get("cluster.vlcm", {})
    r.add("C-11", ["cluster.vlcm"], f"单一映像管理：{vlcm.get('enabled', '未能读取')}", confirm=vlcm.get("enabled") is True, unknown=vlcm.get("enabled") is None)
    encryption, efficiency = settings.get("encryption"), settings.get("data_efficiency")
    kms = s.get("cluster.kms", {})
    keys = ["cluster.settings"] + (["cluster.kms"] if encryption else [])
    r.add("C-12", keys, f"数据加密 {encryption if encryption is not None else '未能读取'}；数据效率 {efficiency if efficiency is not None else '未能读取'}；密钥连接 {kms.get('healthy', '未能读取') if encryption else '不适用'}",
          block=bool(encryption and kms.get("healthy") is False), confirm=bool(encryption or efficiency not in (None, "none")),
          unknown=encryption is None or efficiency is None or bool(encryption and kms.get("healthy") is None))
    license_row = s.get("cluster.vsan_license", {})
    sufficient, text, expiring = entitlement(license_row, new, bool(s.get("new.ownership", {}).get("vsan_already_licensed")))
    known_license_unknown_capacity = bool(s.known("cluster.vsan_license") and license_row and s.known("new.identity") and sufficient is None and license_cost(license_row, new) is not None)
    r.add("C-13", ["cluster.vsan_license", "new.identity", "new.ownership"], text, block=sufficient is False, confirm=expiring or known_license_unknown_capacity or bool(license_row and not license_row.get("expiry_known")),
          unknown=sufficient is None and not known_license_unknown_capacity)
    ha = s.get("cluster.ha", {}).get("issues")
    r.add("C-14", ["cluster.ha"], "HA 配置问题：" + ("、".join(str(x) for x in ha) if ha else "无"), confirm=bool(ha), unknown=ha is None)
    alarms = s.get("cluster.alarms")
    reds = [a for a in alarms or [] if a.get("status") == "red"]
    r.add("C-15", ["cluster.alarms"], "；".join(f"{a.get('name')}／{a.get('object')}／{a.get('time')}" for a in reds) or "无红色活动告警", confirm=bool(reds), unknown=alarms is None)
    auto = settings.get("auto_claim")
    r.add("C-16", ["cluster.settings"], "新主机加入后会自动认领所有可用盘，可能和磁盘规划不一致" if auto else "自动认领未启用或此版本无此开关",
          confirm=auto is True, unknown="auto_claim" not in settings)
    domains = settings.get("fault_domains")
    r.add("C-17", ["cluster.settings"], "故障域：" + ("、".join(x["name"] for x in domains) if domains else "未配置"), confirm=bool(domains), unknown=domains is None)
    return ordered(r.items)


def host_checks(s: Snapshot, template: dict | None = None) -> list[Finding]:
    r = Rules(s)
    ids = hosts(s)
    peers = [s.get(f"host.{h}.identity", {}) for h in ids]
    new = s.get("new.identity", {})
    runtime = s.get("new.runtime", {})
    connection = s.get("new.connection", {})
    r.add("H-01", ["new.connection", "new.identity"], f"管理接口：{s.origin.get('new_host', '')}；连接 {connection.get('connected', '未能读取')}", block=connection.get("connected") is False, unknown=connection.get("connected") is not True, critical=True)
    ownership = s.get("new.ownership", {})
    owner = ownership.get("owner")
    r.add("H-02", ["new.ownership"], f"归属 {owner or '未能读取'}；位置 {ownership.get('location', '未能读取')}；管理服务器 {ownership.get('management_server_ip') or '无'}",
          block=owner == "other" or bool(owner == "this" and ownership.get("location") == "other_cluster" and ownership.get("cluster_vm_count", 0) > 0),
          confirm=owner == "this", unknown=owner not in ("none", "this", "other") or bool(owner == "this" and (not ownership.get("location") or ownership.get("location") == "other_cluster" and ownership.get("cluster_vm_count") is None)), critical=True)
    nv, cv = version(new.get("version")), version(s.get("vc.about", {}).get("version"))
    pv = [version(p.get("version")) for p in peers]
    r.add("H-03", ["new.identity", "vc.about", "cluster.host_ids", *(f"host.{h}.identity" for h in ids)], f"新主机 {new.get('version', '未能读取')} Build {new.get('build', '未能读取')}",
          block=bool(nv and (not supported(new["version"]) or cv and nv > cv or any(v and v[0] != nv[0] for v in pv))),
          confirm=bool(new.get("build") and any(p.get("build") != new["build"] for p in peers)), unknown=not nv or not cv or not ids or any(v is None for v in pv) or not new.get("build") or any(not p.get("build") for p in peers), critical=True)
    vsan = s.get("new.vsan", {})
    r.add("H-04", ["new.vsan"], f"vSAN 已启用 {vsan.get('enabled', '未能读取')}；已有成员归属 {vsan.get('member', '未能读取')}；UUID {vsan.get('uuid') or '无'}",
          block=vsan.get("enabled") is True or vsan.get("member") is True, unknown=vsan.get("enabled") is None or vsan.get("member") is None, critical=True)
    vendors = {vendor_name(p.get("cpu_vendor")) for p in peers}
    vendor = vendor_name(new.get("cpu_vendor"))
    evc = s.get("cluster.settings", {}).get("evc")
    features = s.get("new.cpu_features", {})
    compatible = features.get("evc_compatible") if features.get("evc_mode") == evc else None
    r.add("H-05", ["new.identity", *(f"host.{h}.identity" for h in ids)] + (["new.cpu_features", "vc.evc_modes"] if evc else []),
          f"CPU 厂商 {vendor or '未能读取'}；现有 {'、'.join(vendors)}；EVC {evc or '未开启'}；特性比对 {compatible if evc else '不适用'}",
          block=bool(vendor and vendors and any(v and v != vendor for v in vendors)) or bool(evc and compatible is False), unknown=not vendor or not vendors or not all(vendors) or bool(evc and compatible is None))
    lockdown = runtime.get("lockdown")
    r.add("H-06", ["new.runtime"], f"锁定模式 {lockdown or '未能读取'}", block=bool(lockdown and lockdown != "lockdownDisabled"), unknown=not lockdown)
    net = s.get("new.network", {})
    pnics = net.get("pnics", [])
    template = template or {}
    count = len(template.get("uplinks", []))
    shared = set(template.get("management_shared_positions", []))
    reusable_switches = {sw.get("name") for sw in net.get("switches", []) if any(all(sw.get(k) == ts.get(k) for k in ("name", "type", "mtu")) for ts in template.get("switches", []))}
    available = [n for n in pnics if n.get("link_up") and not n.get("management") and (not n.get("switch") or n.get("switch") in reusable_switches)]
    management_available = [n for n in pnics if n.get("link_up") and n.get("management")]
    available += management_available[:len(shared)]
    driver_rows = [s.get(f"host.{h}.drivers", {}) for h in ids]
    drivers = s.get("new.drivers", {})
    nic_signatures = [driver_signature(p.get("nics")) for p in driver_rows]
    missing_nic = (not drivers.get("nics") or any(any(row.get(k) in (None, "") for k in ("model", "driver", "firmware")) for row in drivers.get("nics", []))
                   or any(any(any(row.get(k) in (None, "") for k in ("model", "driver", "firmware")) for row in p.get("nics", [])) for p in driver_rows))
    r.add("H-07", ["new.network", "new.drivers", *(f"host.{h}.drivers" for h in ids)], f"可用且链路 up 的网卡 {len(available)} 个；模板上联需要 {count} 个；型号、驱动、固件对比见下表",
          block=bool(count and len(available) < count), confirm=bool(drivers.get("nics") and any(x != driver_signature(drivers["nics"]) for x in nic_signatures)) or any(n.get("speed_mbps") is not None and n["speed_mbps"] < template.get("minimum_speed", 0) for n in available),
          unknown=not pnics or not count or missing_nic or any(not x for x in nic_signatures) or any(n.get("speed_mbps") is None for n in available))
    hbas = drivers.get("hbas")
    r.add("H-08", ["new.drivers", *(f"host.{h}.drivers" for h in ids)], "HBA 型号、驱动、固件对比见下表",
          confirm=bool(hbas and any(driver_signature(hbas) != driver_signature(p.get("hbas")) for p in driver_rows)), unknown=not hbas or any(any(row.get(k) in (None, "") for k in ("model", "driver", "firmware")) for row in hbas or []) or any(not p.get("hbas") or any(any(row.get(k) in (None, "") for k in ("model", "driver", "firmware")) for row in p.get("hbas", [])) for p in driver_rows))
    disks = s.get("new.disks")
    eligible = [d for d in disks or [] if usable_disk(d)]
    ssds = [d for d in eligible if d.get("ssd") is True]
    all_flash = s.get("cluster.settings", {}).get("all_flash")
    enough = len(ssds) >= 2 if all_flash is True else bool(ssds and any(d.get("ssd") is False for d in eligible)) if all_flash is False else None
    disk_summary = ("未读到新主机磁盘数据，磁盘检查未执行" if disks is None else
                    f"可用磁盘 {len(eligible)} 块，其中 SSD {len(ssds)} 块；不可用 {len(disks) - len(eligible)} 块；集群 {'全闪' if all_flash else '混合' if all_flash is False else '类型未能读取'}")
    r.add("H-09", ["new.disks", "cluster.settings"], disk_summary,
          block=disks is not None and enough is False, confirm=bool(disks and len(eligible) < len(disks)), unknown=disks is None or enough is None or any(any(d.get(k) is None for k in ("eligible", "ssd", "boot", "partitions", "vmfs", "claimed")) for d in disks or []), critical=disks is not None)
    base = s.get("new.base", {})
    nt, vt = dt(s.get("new.time")), dt(s.get("vc.time"))
    drift = abs((nt - vt).total_seconds()) if nt and vt else None
    r.add("H-10", ["new.base", "new.time", "vc.time"], f"NTP {base.get('ntp_servers', '未能读取')}；ntpd 运行 {base.get('ntpd_running', '未能读取')}；与 vCenter 时间差 {f'{drift:.1f}' if drift is not None else '未能读取'} 秒",
          confirm=not base.get("ntp_servers") or base.get("ntpd_running") is False or bool(drift is not None and drift > 60), unknown=drift is None or base.get("ntpd_running") is None or base.get("ntp_servers") is None)
    r.add("H-11", ["new.base"], f"当前主机名 {base.get('hostname') or '未配置'}，当前域名 {base.get('domain') or '未配置'}",
          confirm=base.get("hostname") in (None, "", "localhost") or not base.get("domain"),
          unknown=base.get("hostname") is None or base.get("domain") is None)
    vms = runtime.get("vms")
    r.add("H-12", ["new.runtime"], f"虚拟机 {len(vms or [])} 台：{'、'.join(vms or []) or '无'}", confirm=bool(vms), unknown=vms is None)
    dvs = [sw for sw in template.get("switches", []) if sw.get("type") == "vds"]
    r.add("H-13", ["new.identity"] + ([f"host.{template['host_id']}.network"] if template.get("host_id") else []),
          "vDS 版本：" + ("、".join(str(sw.get("version")) for sw in dvs) if dvs else "不适用，标准交换机"),
          block=bool(nv and any(version(sw.get("version")) and version(sw["version"]) > nv for sw in dvs)), unknown=not template.get("host_id") or bool(dvs and (nv is None or any(not version(sw.get("version")) for sw in dvs))))
    licenses = s.get("vc.licenses")
    candidates = [row for row in licenses or [] if row.get("product") == "esxi" and license_version_matches(row, new) is not False]
    chosen = select_esxi_license(s, template)
    assessment = assess_esxi_license(s, chosen, template)
    uncertain = any(assess_esxi_license(s, row, template)["sufficient"] is None for row in candidates)
    r.add("H-14", ["vc.licenses", "new.identity", "new.ownership"], assessment["text"] if chosen else "没有查到剩余量足够且版本适用的 ESXi 许可；请客户人工导入许可，软件不导入",
          block=bool(chosen and assessment["blocked"]) or licenses is not None and not chosen and not uncertain,
          confirm=bool(chosen and (assessment["different"] or assessment["expiring"] or assessment["capacity_unconfirmed"])),
          unknown=licenses is None or bool(not chosen and uncertain) or bool(chosen and assessment["unknown"]))
    management = [v for v in net.get("vmks", []) if "management" in v.get("roles", [])]
    peers_management = [v for h in ids for v in s.get(f"host.{h}.network", {}).get("vmks", []) if "management" in v.get("roles", [])]
    def subnet(row):
        try:
            return ipaddress.ip_network(f"{row['ip']}/{row['mask']}", strict=False)
        except (KeyError, ValueError):
            return None
    nets = {subnet(v) for v in peers_management}
    r.add("H-15", ["new.network", *(f"host.{h}.network" for h in ids)], "管理网段：" + "、".join(str(subnet(v)) for v in management),
          confirm=any(subnet(v) not in nets for v in management), unknown=not management or not peers_management or None in nets or any(subnet(v) is None for v in management))
    fields = ("model", "cpu_model", "memory_bytes")
    r.add("H-16", ["new.identity", *(f"host.{h}.identity" for h in ids)], f"型号 {new.get('model', '未能读取')}；CPU {new.get('cpu_model', '未能读取')}；内存 {size(new.get('memory_bytes'))}",
          confirm=any(any(new.get(k) != p.get(k) for k in fields) for p in peers), unknown=not peers or any(new.get(k) is None for k in fields) or any(any(p.get(k) is None for k in fields) for p in peers))
    return ordered(r.items)
