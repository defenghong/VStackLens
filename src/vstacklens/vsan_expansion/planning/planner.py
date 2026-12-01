"""Pure Chinese workflow descriptions. The batch-two API draft lives outside source."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import ipaddress
import json
import re
from uuid import uuid4

from ..checks.rules import entitlement, hosts, size, license_version_matches, usable_disk, select_esxi_license, assess_esxi_license, assigned_esxi_license_id
from ..model import Finding, Snapshot, digest, now, ordered
from .preparation import fqdn


def subnet(row: dict):
    try:
        return ipaddress.ip_network(f"{row['ip']}/{row['mask']}", strict=False)
    except (KeyError, ValueError):
        return None


def planned_hostname_issues(snapshot: Snapshot, plan: dict) -> list[str]:
    base = plan.get("base", {})
    hostname, domain = base.get("hostname"), base.get("domain")
    label = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

    def valid(value):
        return isinstance(value, str) and all(label.fullmatch(part) for part in value.removesuffix(".").split("."))

    full = fqdn(plan)
    if not valid(hostname) or domain not in (None, "") and not valid(domain) or len(full) > 253:
        return ["主机名或域名格式不合规。每段写 1～63 个字母、数字或连字符，首尾用字母或数字，完整域名不超过 253 个字符。"]

    def names(value):
        name = str(value or "").casefold().rstrip(".")
        try:
            ipaddress.ip_address(name)
        except ValueError:
            return {name, name.split(".")[0]} if name else set()
        return set()

    planned_names = names(hostname) | names(full)
    duplicates = []
    for host in hosts(snapshot):
        identity = snapshot.get(f"host.{host}.identity", {})
        peer = snapshot.get(f"host.{host}.base", {})
        peer_names = names(identity.get("name")) | names(peer.get("hostname")) | names(fqdn({"base": peer}))
        if planned_names & peer_names:
            duplicates.append(identity.get("name") or peer.get("hostname") or host)
    return [f"规划主机名与现有节点 {'、'.join(duplicates)} 重复。请选择唯一的主机名，并更新 A 和 PTR 记录。"] if duplicates else []


RELATED_ROLES = {"management", "vmotion", "vsan"}


def service_roles(row: dict, key: str = "") -> list[str]:
    roles = row.get("roles")
    if not isinstance(roles, list):
        roles = [key] if key in ("vmotion", "vsan") else ["vmotion", "vsan"] if key == "shared" else []
    return [role for role in ("management", "vmotion", "vsan", "provisioning", "ft") if role in roles]


def planned_vmks(plan: dict) -> list[tuple[str, dict]]:
    return [(key, row) for key, row in plan.get("network", {}).get("vmks", {}).items() if isinstance(row, dict)]


def template_vmks(template: dict) -> list[tuple[str, dict]]:
    rows = template.get("vmks", [])
    shared = next((v for v in rows if {"vmotion", "vsan"} <= set(service_roles(v))), None)
    if shared:
        return [("shared", shared)]
    return [(role, next((v for v in rows if role in service_roles(v)), {})) for role in ("vmotion", "vsan")]


def structural_network(network: dict) -> dict:
    related_vmks = [v for v in network.get("vmks", []) if set(service_roles(v)) & RELATED_ROLES]
    switch_names = {v.get("switch") for v in related_vmks}
    pg_names = {v.get("portgroup") for v in related_vmks}
    switches = []
    for sw in network.get("switches", []):
        if sw.get("name") not in switch_names:
            continue
        row = {k: deepcopy(v) for k, v in sw.items() if k not in ("id", "uuid", "key", "host_id")}
        uplinks = sw.get("uplinks", [])
        nic_to_slot = {u.get("nic"): u.get("name") or f"uplink{i + 1}" for i, u in enumerate(uplinks) if isinstance(u, dict)}
        row["uplinks"] = [{k: v for k, v in u.items() if k not in ("nic", "mac", "pci", "port_key", "port_id", "key", "host_id")} if isinstance(u, dict) else {"name": f"uplink{i + 1}"} for i, u in enumerate(uplinks)]
        row["uplinks"] = sorted(row["uplinks"], key=lambda u: str(u.get("name", "")))
        row["teaming"] = deepcopy(sw.get("teaming", {}))
        for role in ("active", "standby", "unused"):
            if row["teaming"].get(role) is not None:
                row["teaming"][role] = sorted(nic_to_slot.get(n, n) for n in row["teaming"][role])
        row["portgroups"] = [p for p in row.get("portgroups", []) if p.get("name") in pg_names]
        for pg in row["portgroups"]:
            pg.pop("key", None)
            for role in ("active", "standby", "unused"):
                if (pg.get("teaming") or {}).get(role) is not None:
                    pg["teaming"][role] = sorted(nic_to_slot.get(n, n) for n in pg["teaming"][role])
        row["portgroups"] = sorted(row.get("portgroups", []), key=lambda p: p.get("name", ""))
        switches.append(row)
    vmks = [{**{k: deepcopy(v) for k, v in vmk.items() if k not in ("ip", "device", "mac", "key", "port_id", "plan_key", "suggested_ip")},
             "subnet": str(subnet(vmk))} for vmk in related_vmks]
    return {"switches": sorted(switches, key=lambda sw: sw.get("name", "")),
            "vmks": sorted(vmks, key=lambda v: (str(v.get("roles")), v.get("portgroup", "")))}


def effective_switches(plan: dict) -> list[dict]:
    """One source of truth: reflect edited vmk VLAN/name/MTU in switch plan."""
    network = plan.get("network", {})
    result = deepcopy(network.get("switches", []))
    for sw in result:
        if sw.get("type") == "vss":
            # VSS policies use physical vmnic names; translate template NICs to
            # the selected new-host NICs, while vDS policies keep logical slots.
            selected = {u.get("source_nic"): u.get("selected_nic") for u in network.get("uplinks", []) if u.get("switch") == sw.get("name")}
            selected.update({u.get("name"): u.get("selected_nic") for u in network.get("uplinks", []) if u.get("switch") == sw.get("name")})
            for policy in [sw.get("teaming", {}), *(pg.get("teaming", {}) for pg in sw.get("portgroups", []))]:
                for role in ("active", "standby", "unused"):
                    if policy.get(role) is not None:
                        policy[role] = [selected.get(n, n) for n in policy[role]]
        for vmk in network.get("vmks", {}).values():
            if vmk.get("switch") != sw.get("name"):
                continue
            if isinstance(vmk.get("mtu"), int):
                sw["mtu"] = max(sw.get("mtu") or 0, vmk["mtu"])
            name = vmk.get("portgroup")
            pg = next((p for p in sw.get("portgroups", []) if p.get("name") == name), None)
            if pg is None:
                pg = {"name": name, "teaming": deepcopy(sw.get("teaming", {}))}
                sw.setdefault("portgroups", []).append(pg)
            pg["vlan"] = vmk.get("vlan")
    return result


def teaming_values(policy: dict | None, switch: dict) -> dict:
    result = deepcopy(policy or {})
    if switch.get("type") == "vss":
        slots = {u.get("name"): u.get("nic") for u in switch.get("uplinks", []) if isinstance(u, dict)}
        for role in ("active", "standby", "unused"):
            if isinstance(result.get(role), list):
                result[role] = [slots.get(value, value) for value in result[role]]
    return result


def switch_values(switch: dict) -> dict:
    return {"name": switch.get("name"), "type": switch.get("type"), "mtu": switch.get("mtu"),
            "teaming": teaming_values(switch.get("teaming"), switch),
            "uplinks": sorted(((u.get("name"), u.get("nic"), u.get("role")) for u in switch.get("uplinks", []) if isinstance(u, dict)), key=lambda row: str(row[0]))}


def portgroup_values(group: dict, switch: dict) -> dict:
    return {"name": group.get("name"), "vlan": group.get("vlan"), "teaming": teaming_values(group.get("teaming"), switch)}


def network_template(s: Snapshot, reference: str = "") -> dict:
    available = [(h, s.get(f"host.{h}.network")) for h in hosts(s) if s.known(f"host.{h}.network")]
    if not available:
        return {"host_id": "", "switches": [], "vmks": [], "uplinks": [], "variants": [], "differences": True, "consensus_count": 0}
    signatures = {h: digest(structural_network(n)) for h, n in available}
    counts = Counter(signatures.values())
    winner = counts.most_common(1)[0][0]
    reference = reference if reference in signatures else next(h for h, _ in available if signatures[h] == winner)
    network = next(n for h, n in available if h == reference)
    vmks = [deepcopy(v) for v in network.get("vmks", []) if set(service_roles(v)) & RELATED_ROLES]
    required_switches = {v.get("switch") for v in vmks if set(v.get("roles", [])) & {"vsan", "vmotion"}}
    switches = [deepcopy(sw) for sw in network.get("switches", []) if sw.get("name") in required_switches]
    related_portgroups = {v.get("portgroup") for v in vmks}
    for sw in switches:
        sw["portgroups"] = [p for p in sw.get("portgroups", []) if p.get("name") in related_portgroups]
    pnics = {n["device"]: n for n in network.get("pnics", [])}
    management_switches = {v.get("switch") for v in vmks if "management" in v.get("roles", [])}
    uplinks, management_shared = [], []
    for sw in switches:
        all_used = sw.get("uplinks", [])
        for index, source in enumerate(all_used):
            row = source if isinstance(source, dict) else {"nic": source, "name": f"uplink{index + 1}"}
            nic = row.get("nic", "")
            slot = f"{sw['name']}/{row.get('name') or f'未能识别上联{index + 1}'}"
            uplinks.append({"slot": slot, "switch": sw["name"], "source_nic": nic, "name": row.get("name", ""),
                            "role": row.get("role", "active"), "speed_mbps": pnics.get(nic, {}).get("speed_mbps"),
                            "neighbor": pnics.get(nic, {}).get("neighbor"), "type": sw.get("type"),
                            "mapping_known": not (sw.get("type") == "vds" and (not row.get("name") or sw.get("uplink_mapping_complete") is False))})
            if sw["name"] in management_switches:
                management_shared.append(slot)
    return {"host_id": reference, "host_name": s.get(f"host.{reference}.identity", {}).get("name") or "未能读取主机名", "switches": switches, "vmks": vmks, "uplinks": uplinks,
            "management_shared_positions": management_shared,
            "minimum_speed": min((u["speed_mbps"] for u in uplinks if u.get("speed_mbps")), default=0),
            "consensus_count": counts[signatures[reference]], "differences": len(counts) > 1,
            "variants": [{"host_id": h, "name": s.get(f"host.{h}.identity", {}).get("name") or "未能读取主机名",
                          "count": counts[signatures[h]], "network": structural_network(n)} for h, n in available],
            "reference_only_differences": [{"host_id": h, "host_name": s.get(f"host.{h}.identity", {}).get("name") or "未能读取主机名", "note": "仅供参考，不影响扩容模板一致性", "switches": [deepcopy(sw) for sw in n.get("switches", []) if sw.get("name") not in {v.get("switch") for v in n.get("vmks", []) if set(service_roles(v)) & RELATED_ROLES}],
                                           "portgroups": [{"switch": sw.get("name"), "portgroups": [deepcopy(p) for p in sw.get("portgroups", []) if p.get("name") not in {v.get("portgroup") for v in n.get("vmks", []) if set(service_roles(v)) & RELATED_ROLES}]} for sw in n.get("switches", [])],
                                           "vmks": [deepcopy(v) for v in n.get("vmks", []) if not set(service_roles(v)) & RELATED_ROLES]}
                                          for h, n in available]}


def suggested_ip(s: Snapshot, template_vmk: dict) -> str:
    network = subnet(template_vmk)
    if network is None or network.version != 4:
        return ""
    all_vmks = s.get("vc.inventory", {}).get("vmks", [])
    occupied = {str(v.get("ip")) for v in all_vmks}
    integers = [int(ipaddress.ip_address(v["ip"])) for v in all_vmks if subnet(v) == network and v.get("ip")]
    start = max(integers, default=int(network.network_address)) + 1
    for number in range(start, min(start + 4096, int(network.broadcast_address))):
        address = str(ipaddress.ip_address(number))
        if address not in occupied and address != str(template_vmk.get("gateway", "")):
            return address
    return ""


def recommend_uplinks(template: dict, new_network: dict) -> list[dict]:
    used: set[str] = set()
    result = []
    for uplink in template.get("uplinks", []):
        candidates = [n for n in new_network.get("pnics", []) if n["device"] not in used and n.get("link_up")
                      and (not n.get("management") and (not n.get("switch") or n.get("switch") == uplink.get("switch")) or n.get("management") and uplink["slot"] in template.get("management_shared_positions", []))]
        neighbor = uplink.get("neighbor") or {}
        matches = [n for n in candidates if neighbor.get("switch") and (n.get("neighbor") or {}).get("switch") == neighbor["switch"]]
        candidates.sort(key=lambda n: (n.get("speed_mbps") != uplink.get("speed_mbps"), n["device"] != uplink.get("source_nic"), n["device"]))
        chosen = (matches or candidates or [None])[0]
        row = {**uplink, "selected_nic": chosen["device"] if chosen else "", "recommendation": "邻居交换机相符，请核对端口" if matches else "推测，请核对（按链路状态和速率）"}
        result.append(row)
        if chosen:
            used.add(chosen["device"])
    return result


def build_plan(s: Snapshot, reference: str = "") -> dict:
    t = network_template(s, reference)
    base = deepcopy(s.get(f"host.{t['host_id']}.base", {}))
    current_base = s.get("new.base", {})
    # A host name is unique, unlike DNS/NTP settings. Never copy a peer's name.
    base["hostname"] = current_base.get("hostname", "")
    for key in ("ntpd_running", "ntpd_policy"):
        base.pop(key, None)
    vmks = {}
    for key, source in template_vmks(t):
        roles = [role for role in ("vmotion", "vsan") if role in service_roles(source)] or [key]
        vmks[key] = {**deepcopy(source), "ip": "", "suggested_ip": suggested_ip(s, source), "roles": roles}
    disks = s.get("new.disks", [])
    usable = [d for d in disks if usable_disk(d)]
    ssds = sorted((d for d in usable if d.get("ssd")), key=lambda d: d.get("size_bytes", 0))
    groups = s.get(f"host.{t['host_id']}.disk_groups", [])
    all_flash = s.get("cluster.settings", {}).get("all_flash")
    recommended = []
    for old in groups:
        if not ssds:
            break
        cache = ssds.pop(0)
        usable = [d for d in usable if d["id"] != cache["id"]]
        capacities = [d for d in usable if d.get("ssd") is all_flash][:min(len(old.get("capacity", [])), 7)]
        if not capacities:
            break
        capacity_ids = [d["id"] for d in capacities]
        recommended.append({"cache": cache["id"], "capacity": capacity_ids})
        usable = [d for d in usable if d["id"] not in capacity_ids]
        ssds = [d for d in ssds if d["id"] not in capacity_ids]
    chosen = select_esxi_license(s, t)
    return {"schema_version": 1, "id": uuid4().hex, "created_at": now(), "template_host": t["host_id"],
            "target": deepcopy(s.get("cluster.identity", {})), "new_host": s.origin.get("new_host", ""),
            "base": base, "network": {"mode": "configure", "switches": deepcopy(t.get("switches", [])),
            "uplinks": recommend_uplinks(t, s.get("new.network", {})), "vmks": vmks},
            "disk_groups": recommended, "license_id": chosen["id"] if chosen else "",
            "fault_domain": "", "cleanup_disk_ids": [], "probe_results": {}}


P_META = {
    "P-01": ("网卡选择", "上联选全、无重复、链路 up，管理上联共用需符合模板", "错误映射会影响网络连通", "网络规划 → 上联对应，核对网卡、链路、接线与管理网络占用。"),
    "P-02": ("vmk 地址", "有效 IPv4、同模板网段、网关同网段、无已知重复或探测回应", "重复或错误地址会影响网络", "网络规划 → vMotion／vSAN，更换地址并核对掩码与网关。"),
    "P-03": ("网络参数与模板差异", "逐项确认 VLAN、MTU、掩码、网关、TCP/IP 栈和绑定差异", "差异需要客户网络支持", "网络规划核对差异，并确认交换机允许所需 VLAN 和 MTU。"),
    "P-04": ("现有网络模板差异", "现有节点配置不一致时选择参考节点并确认", "无法自动确定唯一模板", "网络规划 → 现有节点模板，查看各节点差异并选择参考节点。"),
    "P-05": ("磁盘组合法性", "每组 1 块 SSD 缓存盘、1～7 块容量盘；无重复且资格可用", "不合法或已占用磁盘不能建组", "磁盘规划调整缓存盘和容量盘；清理磁盘由人工单独完成。"),
    "P-06": ("磁盘布局与模板差异", "磁盘组数、容量盘数及缓存容量与模板一致，差异需确认", "布局差异影响容量和性能分布", "磁盘规划核对现有节点模板并确认布局差异。"),
    "P-07": ("故障域归属", "存在故障域时必须选定新主机归属", "放置影响容错布局", "磁盘规划 → 故障域，选择已有故障域。"),
    "P-08": ("新主机已有配置", "同名对象及已有角色 vmk 必须与规划一致", "覆盖已有配置可能中断网络", "在 ESXi Host Client 核对冲突；不覆盖冲突配置，完全相同的配置直接沿用。"),
    "P-09": ("规划许可", "选择版本适用且剩余足够的 ESXi 许可", "缺少许可不能完成分配", "基础配置选择许可；不足时在人工步骤导入后重新读取。"),
}


def _verify_network(s: Snapshot, plan: dict, use_plan: bool = False) -> list[Finding]:
    template = network_template(s, plan.get("template_host", ""))
    reference = s.get(f"host.{template['host_id']}.network", {})
    actual = s.get("new.network", {})
    evidence = s.evidence(["new.network", f"host.{template['host_id']}.network"])
    if use_plan:
        # Readback of configured service networks follows the approved plan.
        # Management transport remains bound to its original incumbent template.
        management = [deepcopy(v) for v in reference.get("vmks", []) if "management" in service_roles(v)]
        management_switches = {v.get("switch") for v in management}
        management_pgs = {v.get("portgroup") for v in management}
        switches = {sw.get("name"): deepcopy(sw) for sw in reference.get("switches", []) if sw.get("name") in management_switches}
        for sw in effective_switches(plan):
            desired = deepcopy(sw)
            desired["uplinks"] = [{"name": u.get("name"), "nic": u.get("selected_nic"), "role": u.get("role")} for u in plan.get("network", {}).get("uplinks", []) if u.get("switch") == sw.get("name")]
            if sw.get("name") in management_switches:
                # Only service portgroups can extend a shared management switch.
                original = switches[sw["name"]]
                extras = [pg for pg in desired.get("portgroups", []) if pg.get("name") not in management_pgs]
                replaced = {pg.get("name") for pg in extras}
                original["portgroups"] = [pg for pg in original.get("portgroups", []) if pg.get("name") not in replaced] + extras
            else:
                switches[sw.get("name")] = desired
        reference = {**reference, "switches": list(switches.values()), "vmks": management + [deepcopy(row) for _, row in planned_vmks(plan)]}
        original_uplinks = {u.get("slot"): u for u in template.get("uplinks", [])}
        template = {**template, "vmks": reference["vmks"], "switches": reference["switches"], "uplinks": [
            {**u, "role": original_uplinks.get(u.get("slot"), {}).get("role") if u.get("switch") in management_switches else u.get("role"),
             "mapping_known": original_uplinks.get(u.get("slot"), {}).get("mapping_known", False)} for u in plan.get("network", {}).get("uplinks", [])]}
        evidence["plan.network"] = {"sources": ["已确认方案 network；管理网络继续沿原节点模板"], "status": "ok", "read_at": plan.get("created_at"), "value": deepcopy(plan.get("network", {}))}
    findings = []
    def result(code, title, rows, *, missing=False, confirm=False):
        reference_label = "已确认方案" if use_plan else "现有节点"
        differences = [f"{field}：{reference_label} {old} → 新主机 {new}" for field, old, new in rows if old != new]
        def has_unknown(value):
            return value is None or isinstance(value, dict) and any(has_unknown(v) for v in value.values()) or isinstance(value, list) and any(has_unknown(v) for v in value)
        unknown = missing or any(has_unknown(old) or has_unknown(new) or field == "teaming" and (not old or not new) for field, old, new in rows)
        findings.append(Finding(code, title.replace("手工网络核对", "配置读回核对") if use_plan else title, "block" if unknown or differences and not confirm else "confirm" if confirm else "pass",
                                "；".join(differences) or ("未能读回完整配置" if unknown else "与已确认方案一致；管理网符合原模板" if use_plan else "与现有节点模板及规划一致"),
                                "服务网络必须逐项符合已确认方案；管理网络仍符合原模板" if use_plan else "手工配置必须逐项符合现有节点模板和已选上联、IP规划", "核对不通过就不能继续加入集群",
                                "核对列出的差异，处理后重新读取网络验证。", s.origin.get("new_host", ""), unknown, evidence))
    canonical_old = structural_network(reference)
    canonical_new = structural_network(actual)
    for sw in canonical_old.get("switches", []):
        current = next((v for v in canonical_new.get("switches", []) if v.get("name") == sw.get("name")), {})
        fields = ("type", "name", "mtu", "teaming")
        result("N-01/" + str(sw.get("name")), "手工网络核对：交换机 " + str(sw.get("name")), [(k, sw.get(k), current.get(k)) for k in fields], missing=not current)
        for pg in sw.get("portgroups", []):
            current_pg = next((v for v in current.get("portgroups", []) if v.get("name") == pg.get("name")), {})
            result("N-02/" + str(sw.get("name")) + "/" + str(pg.get("name")), "手工网络核对：端口组 " + str(pg.get("name")),
                   [(k, pg.get(k), current_pg.get(k)) for k in ("name", "vlan", "teaming")], missing=not current_pg)
    for uplink in template.get("uplinks", []):
        mapping = next((u for u in plan.get("network", {}).get("uplinks", []) if u.get("slot") == uplink.get("slot")), {})
        sw = next((v for v in actual.get("switches", []) if v.get("name") == uplink.get("switch")), {})
        current = next((u for u in sw.get("uplinks", []) if isinstance(u, dict) and u.get("name") == uplink.get("name")), {})
        result("N-03/" + str(uplink.get("slot")), "手工网络核对：上联 " + str(uplink.get("slot")),
               [("上联网卡（按所选映射）", mapping.get("selected_nic"), current.get("nic")), ("活动／备用／未用", uplink.get("role"), current.get("role"))],
               missing=not mapping or not current or uplink.get("mapping_known") is False)
    planned = dict(planned_vmks(plan))
    for key, source in template_vmks(template):
        roles = [r for r in ("vmotion", "vsan") if r in service_roles(source)]
        candidates = [v for v in actual.get("vmks", []) if set(roles) <= set(service_roles(v)) and ("management" not in service_roles(v) or "management" in service_roles(source))]
        row = planned.get(key, {})
        current = next((v for v in candidates if v.get("ip") == row.get("ip")), candidates[0] if candidates else {})
        fields = ("switch_type", "switch", "portgroup", "vlan", "mask", "gateway", "mtu", "tcpip_stack")
        comparisons = [(k, source.get(k), current.get(k)) for k in fields]
        comparisons.extend([("服务标记", service_roles(source), service_roles(current)), ("网段", str(subnet(source)), str(subnet(current)))])
        if row.get("ip"):
            comparisons.append(("规划 IP", row["ip"], current.get("ip")))
        result("N-04/" + key, "手工网络核对：" + " + ".join(roles), comparisons, missing=not source or not current or len(candidates) != 1)
    # Management addresses are host-specific, but its transport must match.
    old_management = [v for v in reference.get("vmks", []) if "management" in service_roles(v)]
    new_management = [v for v in actual.get("vmks", []) if "management" in service_roles(v)]
    for index, source in enumerate(old_management):
        current = new_management[index] if index < len(new_management) else {}
        result("N-04/management/" + str(index), "手工网络核对：管理 vmk",
               [(k, source.get(k), current.get(k)) for k in ("switch_type", "switch", "portgroup", "vlan", "mask", "gateway", "mtu", "tcpip_stack")] + [("管理网段", str(subnet(source)), str(subnet(current)))], missing=not current)
        extra = set(service_roles(current)) - set(service_roles(source))
        if extra:
            result("N-05/management/" + str(index), "管理 vmk 额外服务标记", [("服务标记", service_roles(source), service_roles(current))], confirm=True)
    if not template.get("host_id") or not old_management:
        result("N-00", "手工网络核对：读取完整性", [], missing=True)
    return ordered(findings)


def verify_network(s: Snapshot, plan: dict) -> list[Finding]:
    """X-05: manually configured networks must match the incumbent template."""
    return _verify_network(s, plan)


def verify_planned_network(s: Snapshot, plan: dict) -> list[Finding]:
    """X-07: configured services match the approved plan; management stays protected."""
    return _verify_network(s, plan, use_plan=True)


def validate_plan(s: Snapshot, plan: dict) -> list[Finding]:
    findings = []
    t = network_template(s, plan.get("template_host", ""))
    def add(code, current, keys, *, block=False, confirm=False, unknown=False, suffix=""):
        title, required, impact, remedy = P_META[code]
        missing = any(not s.known(k) for k in keys)
        unknown = bool(unknown or missing)
        findings.append(Finding(code + suffix, title, "block" if block else "confirm" if confirm or unknown else "pass", current, required, impact, remedy,
                                s.origin.get("new_host", ""), unknown, s.evidence(keys)))
    hostname_issues = planned_hostname_issues(s, plan)
    findings.append(Finding(
        "P-10", "规划主机名", "block" if hostname_issues else "pass",
        " ".join(hostname_issues) or f"{fqdn(plan)} 的格式合法，与已读取的现有节点名称不重复",
        "符合 DNS 主机名规则，且主机名和完整域名在现有节点中唯一",
        "名称重复或不合规会影响解析与主机识别",
        "在地址规划与基础配置页修改主机名或域名，再核对 DNS 记录。",
        s.origin.get("new_host", ""),
        evidence={"plan.hostname": {"status": "ok", "sources": ["规划值与现有节点名称"], "value": fqdn(plan)}},
    ))
    network = plan.get("network", {})
    mappings = network.get("uplinks", [])
    nics = {n["device"]: n for n in s.get("new.network", {}).get("pnics", [])}
    selected = [u.get("selected_nic", "") for u in mappings]
    issues, notes = [], []
    expected_slots = {u["slot"] for u in t.get("uplinks", [])}
    actual_slots = [u.get("slot") for u in mappings]
    if len(mappings) != len(t.get("uplinks", [])) or not mappings or any(not n for n in selected) or set(actual_slots) != expected_slots or len(actual_slots) != len(set(actual_slots)):
        issues.append("上联位置未选全")
    if len(selected) != len(set(selected)):
        issues.append("同一张网卡被选了两次")
    for u in mappings:
        nic = nics.get(u.get("selected_nic", ""), {})
        if not nic.get("link_up"):
            issues.append(f"{u.get('slot')} 所选网卡不存在或链路 down")
        if nic.get("management") and u.get("slot") not in t.get("management_shared_positions", []):
            issues.append(f"{nic.get('device')} 已被管理网络占用")
        if nic.get("switch") and not nic.get("management") and nic.get("switch") != u.get("switch"):
            issues.append(f"{nic.get('device')} 已被交换机 {nic.get('switch')} 占用")
        original = next((v for v in t.get("uplinks", []) if v.get("slot") == u.get("slot")), {})
        if nic.get("speed_mbps") is not None and original.get("speed_mbps") is not None and nic["speed_mbps"] < original["speed_mbps"]:
            notes.append(f"{nic['device']} {nic['speed_mbps']} Mbps 低于模板 {original['speed_mbps']} Mbps")
    mapping_unknown = any(u.get("mapping_known") is False for u in t.get("uplinks", []))
    if mapping_unknown:
        notes.append("vDS 上联槽位未能完整读取，不能假定为 uplink1／uplink2")
    add("P-01", "；".join(issues + notes) or "所有上联映射完整，链路及占用符合模板", ["new.network"], block=bool(issues), confirm=bool(notes),
        unknown=mapping_unknown or any(nics.get(name, {}).get("speed_mbps") is None for name in selected))
    own_addresses = {str(v.get("ip")) for v in s.get("new.network", {}).get("vmks", [])}
    # Same host, identical role/config is reusable; never suppress other-host conflicts.
    own_id = s.get("new.ownership", {}).get("inventory_host_id")
    existing_other = {str(v.get("ip")) for v in s.get("vc.inventory", {}).get("vmks", []) if v.get("host_id") != own_id or not own_id}
    planned_addresses = [v.get("ip", "") for v in network.get("vmks", {}).values()]
    templates = dict(template_vmks(t))
    planned_rows = planned_vmks(plan)
    if set(network.get("vmks", {})) != set(templates):
        add("P-02", "规划 vmk 数量或共用／分开结构与现有节点不同", [f"host.{t['host_id']}.network"], block=True, suffix="/structure")
    for role, row in planned_rows:
        original = templates.get(role, {})
        errors = []
        roles = service_roles(row, role)
        expected_roles = [v for v in ("vmotion", "vsan") if v in service_roles(original)]
        if not expected_roles or roles != expected_roles:
            errors.append("vmk 服务标记与现有节点共用／分开结构不同")
        try:
            address = ipaddress.ip_address(row.get("ip", ""))
            net = subnet(row)
            reference_net = subnet(original)
            if address.version != 4 or net is None or reference_net is None or address not in reference_net or address in (reference_net.network_address, reference_net.broadcast_address):
                errors.append("IP 不在模板可用网段内")
            if net is not None and address in (net.network_address, net.broadcast_address):
                errors.append("IP 是规划网段的网络地址或广播地址")
            gateway = row.get("gateway")
            if gateway and (net is None or ipaddress.ip_address(gateway) not in net):
                inherited_default = (row.get("tcpip_stack") == original.get("tcpip_stack") == "defaultTcpipStack"
                                     and gateway == original.get("gateway")
                                     and any("management" in service_roles(v) and v.get("gateway") == gateway
                                             and subnet(v) is not None and ipaddress.ip_address(gateway) in subnet(v)
                                             for v in t.get("vmks", []))
                                     and any("management" in service_roles(v) and v.get("gateway") == gateway
                                             for v in s.get("new.network", {}).get("vmks", [])))
                if not inherited_default:
                    errors.append("网关不在规划网段内，且不是沿用已核实的默认 TCP/IP 栈管理网关")
            if row["ip"] in existing_other or row["ip"] in own_addresses and not any(set(roles) <= set(service_roles(v)) and v.get("ip") == row["ip"] for v in s.get("new.network", {}).get("vmks", [])):
                errors.append("vCenter 或新主机已有 vmk 使用此 IP")
            if planned_addresses.count(row["ip"]) > 1:
                errors.append("本次规划 IP 重复")
        except ValueError:
            errors.append("IP、掩码或网关格式错误")
        target_switch = next((sw for sw in network.get("switches", []) if sw.get("name") == row.get("switch")), None)
        if not target_switch or not row.get("portgroup") or not row.get("tcpip_stack"):
            errors.append("交换机、端口组或 TCP/IP 栈未规划完整")
        if not isinstance(row.get("vlan"), int) or not 0 <= row["vlan"] <= 4095 or not isinstance(row.get("mtu"), int) or not 576 <= row["mtu"] <= 9000:
            errors.append("VLAN 或 MTU 无效")
        probe = plan.get("probe_results", {}).get(role, {})
        if probe.get("ip") == row.get("ip") and probe.get("reply") is True:
            errors.append("探测有设备回应，地址已被占用")
        add("P-02", f"{role} {row.get('ip') or '未填写'}；" + ("；".join(errors) or "地址校验通过（不代表客户网络中一定无人使用）"), ["vc.inventory", "new.network"], block=bool(errors), suffix=f"/{role}")
        for field in ("vlan", "mtu", "mask", "gateway", "tcpip_stack", "portgroup", "switch"):
            if row.get(field) != original.get(field):
                add("P-03", f"{role}／{field}：{original.get(field)} → {row.get(field)}", [f"host.{t['host_id']}.network"], confirm=True, suffix=f"/{role}/{field}")
    for index, sw in enumerate(network.get("switches", [])):
        original = next((v for v in t.get("switches", []) if v.get("name") == sw.get("name")), {})
        if sw.get("teaming") != original.get("teaming"):
            add("P-03", f"{sw.get('name')} 网卡绑定：{original.get('teaming')} → {sw.get('teaming')}", [f"host.{t['host_id']}.network"], confirm=True, suffix=f"/teaming/{index}")
    add("P-04", f"参考节点 {t.get('host_name') or '未能读取主机名'}，{t.get('consensus_count', 0)} 台一致" + ("；现有节点网络有差异，需核对所选模板" if t.get("differences") else "；现有节点网络一致"),
        [f"host.{h}.network" for h in hosts(s)], confirm=t.get("differences"), unknown=not t.get("host_id"))
    disk_read = s.known("new.disks")
    disks = {d["id"]: d for d in s.get("new.disks", [])}
    groups = plan.get("disk_groups", [])
    flash = s.get("cluster.settings", {}).get("all_flash")
    errors, chosen_ids = [], []
    if disk_read and not groups:
        errors.append("尚未规划磁盘组")
    for index, group in enumerate(groups if disk_read else [], 1):
        cache = disks.get(group.get("cache"), {})
        capacity = group.get("capacity", [])
        if cache.get("ssd") is not True:
            errors.append(f"磁盘组 {index} 缺少有效 SSD 缓存盘")
        if not 1 <= len(capacity) <= 7:
            errors.append(f"磁盘组 {index} 容量盘必须为 1～7 块")
        chosen_ids.extend([group.get("cache", ""), *capacity])
        if any(disks.get(d, {}).get("ssd") is not flash for d in capacity):
            errors.append(f"磁盘组 {index} 全闪／混合与集群不一致")
    if len(chosen_ids) != len(set(chosen_ids)):
        errors.append("磁盘被重复使用")
    for key in chosen_ids:
        d = disks.get(key, {})
        if not usable_disk(d):
            errors.append(f"磁盘不可用：{key}")
    disk_summary = "；".join(errors) or f"{len(groups)} 个磁盘组，磁盘资格及布局合法"
    add("P-05", disk_summary if disk_read else "未读到新主机磁盘数据，磁盘组校验未执行",
        ["new.disks", "cluster.settings"], block=bool(errors))
    old_groups = s.get(f"host.{t['host_id']}.disk_groups", [])
    differences = []
    if len(groups) != len(old_groups):
        differences.append(f"磁盘组数 {len(old_groups)} → {len(groups)} 个")
    for index, group in enumerate(groups):
        if index < len(old_groups):
            old = old_groups[index]
            if len(group.get("capacity", [])) != len(old.get("capacity", [])):
                differences.append(f"第 {index + 1} 组容量盘数 {len(old.get('capacity', []))} → {len(group.get('capacity', []))} 块")
            cache_size = disks.get(group.get("cache"), {}).get("size_bytes")
            previous_size = old.get("cache", {}).get("size_bytes")
            if cache_size is not None and previous_size is not None and cache_size < previous_size:
                differences.append(f"第 {index + 1} 组缓存盘 {size(previous_size)} → {size(cache_size)}")
    add("P-06", ("；".join(differences) or "磁盘布局与参考节点一致") if disk_read else "未读到新主机磁盘数据，无法比较布局",
        [f"host.{t['host_id']}.disk_groups", "new.disks"], confirm=disk_read and bool(differences))
    domains = s.get("cluster.settings", {}).get("fault_domains", [])
    names = {d["name"] for d in domains}
    add("P-07", f"故障域：{plan.get('fault_domain') or '未选择' if domains else '不适用'}", ["cluster.settings"], block=bool(domains and plan.get("fault_domain") not in names))
    old_network = s.get("new.network", {})
    conflicts, reuse = [], []
    all_existing_pgs = [p for sw in old_network.get("switches", []) for p in sw.get("portgroups", [])]
    for sw in effective_switches(plan):
        current = next((o for o in old_network.get("switches", []) if o.get("name") == sw.get("name")), None)
        if current:
            same = current.get("type") == sw.get("type") and current.get("mtu") == sw.get("mtu") and teaming_values(current.get("teaming"), current) == teaming_values(sw.get("teaming"), sw)
            planned_uplinks = sorted((u.get("name", ""), u.get("selected_nic", ""), u.get("role", "active")) for u in mappings if u.get("switch") == sw.get("name"))
            current_uplinks = sorted((u.get("name", ""), u.get("nic", ""), u.get("role", "active")) for u in current.get("uplinks", []) if isinstance(u, dict))
            same = same and planned_uplinks == current_uplinks
            (reuse if same else conflicts).append(f"交换机 {sw['name']}")
        for pg in sw.get("portgroups", []):
            existing = next((p for p in all_existing_pgs if p.get("name") == pg.get("name")), None)
            if existing:
                parent = next((v for v in old_network.get("switches", []) if existing in v.get("portgroups", [])), {})
                (reuse if parent.get("name") == sw.get("name") and portgroup_values(existing, parent) == portgroup_values(pg, sw) else conflicts).append(f"端口组 {pg['name']}")
    management_services = set().union(*(set(service_roles(v)) for v in t.get("vmks", []) if "management" in service_roles(v)))
    for vmk in old_network.get("vmks", []):
        if "management" not in service_roles(vmk):
            continue
        extras = set(service_roles(vmk)) - management_services - {"management"}
        if extras:
            add("P-08", f"管理 {vmk.get('device', 'vmk')} 上也开着 {'、'.join(sorted(extras))}，现有节点没有", ["new.network", f"host.{t['host_id']}.network"], confirm=True, suffix="/management/" + str(vmk.get("device", "unknown")))
    for role, row in planned_rows:
        for current in old_network.get("vmks", []):
            if "management" in service_roles(current) and "management" not in service_roles(templates.get(role, {})):
                continue
            if set(service_roles(row, role)) & set(service_roles(current)):
                same = set(service_roles(row, role)) <= set(service_roles(current)) and all(current.get(k) == row.get(k) for k in ("ip", "mask", "gateway", "vlan", "mtu", "tcpip_stack", "portgroup", "switch"))
                (reuse if same else conflicts).append(f"{role} vmk {current.get('device')}")
    add("P-08", f"冲突：{'、'.join(conflicts) or '无'}；可沿用：{'、'.join(reuse) or '无'}", ["new.network"], block=bool(conflicts), confirm=bool(reuse))
    row = next((l for l in s.get("vc.licenses", []) if l.get("id") == plan.get("license_id") and l.get("product") == "esxi"), None)
    assessment = assess_esxi_license(s, row, t)
    add("P-09", assessment["text"] if row else "尚未选择 ESXi 许可；请客户人工导入，软件不导入", ["vc.licenses", "new.identity"], block=not row or assessment["blocked"],
        confirm=assessment["expiring"] or assessment["different"] or assessment["capacity_unconfirmed"], unknown=bool(row and assessment["unknown"]))
    if network.get("mode", "configure") == "verify_only":
        findings.extend(verify_network(s, plan))
    return ordered(findings)


def capacity_change(s: Snapshot, plan: dict) -> dict:
    disks = {d["id"]: d for d in s.get("new.disks", [])}
    capacities = [d for g in plan.get("disk_groups", []) for d in g.get("capacity", [])]
    added = sum(disks.get(d, {}).get("size_bytes", 0) or 0 for d in set(capacities))
    before = s.get("cluster.capacity", {}).get("total_bytes")
    return {"before": before, "added": added, "after": before + added if before is not None else None,
            "note": "裸容量仅计算容量盘，不包含缓存盘；不等于按存储策略可用的业务容量。"}


def manual_steps(s: Snapshot, plan: dict, findings: list[Finding]) -> list[dict]:
    steps = []
    def add(key, stage, target, action, why, how, verification):
        steps.append({"id": key, "stage": stage, "target": target, "action": action, "why": why, "how": how, "verification": verification})
    for f in findings:
        if f.grade == "block" and not f.code.startswith("P-"):
            add(f"resolve/{f.code}", "before", f.object_name, f"处理 {f.code} {f.title}", f.impact, f.remedy, "check:" + f.code)
            steps[-1]["current"] = f.current
    requirements = switch_requirements(plan)
    if requirements:
        add("physical_network", "before", "物理交换机的新主机上联端口", "确认物理交换机 VLAN、MTU 和端口", "确保新主机各网络可达", requirements + "\n核对端口模式（trunk/access）、绑定方式与现有节点一致。",
            "manual:无法自动核实，已人工确认；最终检查会用新主机对应 vmk 做大包 ping 再验一次。")
        steps[-1]["current"] = "软件未读取物理交换机端口配置。"
        steps[-1]["planned_values"] = {sw["name"]: sw.get("teaming") for sw in plan.get("network", {}).get("switches", [])}
    for key in plan.get("cleanup_disk_ids", []):
        d = next((d for d in s.get("new.disks", []) if d["id"] == key), None)
        if d and d.get("boot") is False and any(d.get(k) is True for k in ("partitions", "vmfs", "claimed")):
            add("clean/" + key, "before", f"{key}／序列号 {d.get('serial') or '未能读取'}", "人工清理指定磁盘", "已有分区或旧 vSAN 信息，软件不清理",
                "先确认该盘无业务数据及不是启动盘；ESXi Host Client → 存储 → 设备 → 核对设备标识和序列号后清理。此操作会删除盘上数据。", "disk:" + key)
    if not plan.get("license_id"):
        add("import_license", "before", "vCenter 许可库存", "导入 ESXi 许可", "当前没有选定足够的许可", "菜单 → 管理 → 许可 → 许可证 → 添加；返回后重新读取并选择。", "license")
    template = network_template(s, plan.get("template_host", ""))
    management_target = [v for v in template.get("vmks", []) if "management" in v.get("roles", []) and v.get("switch_type") == "vds"]
    management_current = [v for v in s.get("new.network", {}).get("vmks", []) if "management" in v.get("roles", [])]
    if management_target and any(v.get("switch_type") != "vds" for v in management_current):
        add("management_migration", "during", s.origin.get("new_host", ""), "把管理网络迁到 vDS", "迁移错误会导致主机断连；软件不执行这一步",
            "vSphere Client → 网络 → 目标 vDS → 添加和管理主机 → 管理主机网络 → 迁移 VMkernel 管理适配器；先准备带外控制台，核对上联与 VLAN。", "management_vds")
    from .preparation import preparation_tasks, REQUIRED
    for step in steps:
        if step["stage"] == "before": step["tier"] = REQUIRED
    steps.extend(preparation_tasks(s, plan))
    return steps


def switch_requirements(plan: dict) -> str:
    lines = []
    network = plan.get("network", {})
    for uplink in network.get("uplinks", []):
        vmks = [v for v in network.get("vmks", {}).values() if v.get("switch") == uplink.get("switch")]
        vlans = sorted({str(v.get("vlan", "未能读取")) for v in vmks})
        mtus = sorted({str(v.get("mtu", "未能读取")) for v in vmks})
        lines.append(f"{uplink.get('selected_nic') or '未选择网卡'} → {uplink.get('slot')}；放行 VLAN {', '.join(vlans)}；端到端 MTU {', '.join(mtus)}；绑定角色 {uplink.get('role')}")
    return "\n".join(lines)


def future_steps(s: Snapshot, plan: dict, manuals: list[dict]) -> list[dict]:
    rows = []
    target = s.origin.get("new_host", "新主机")
    def add(number, who, action, obj, before, after, verify, methods, checkpoint="① 开始执行"):
        rows.append({"number": number, "who": who, "action": action, "object": obj, "before": before, "after": after,
                     "verify": verify, "checkpoint": checkpoint, "write_methods": methods,
                     "failure": f"停止在第 {number} 步；读取当前状态，保留已完成变更，不自动回退。"})
    if any(m["stage"] == "before" for m in manuals):
        add(1, "人工", "完成并核实开始前的人工步骤", target, "待核实", "已核实或已人工确认", "逐项读回；无法读回的记录确认人和时间", [])
    ownership = s.get("new.ownership", {})
    if ownership.get("owner") != "this":
        add(2, "软件", "加入 vCenter，挂在数据中心下，不进集群", plan.get("target", {}).get("datacenter", "数据中心"), ownership, "数据中心下的独立主机", "读 parent、管理服务器及集群归属", [])
    if s.get("new.runtime", {}).get("maintenance") is not True:
        add(3, "软件", "新主机进入维护模式", target, "非维护模式", "维护模式", "runtime.inMaintenanceMode=True；未接纳业务虚拟机", [])
    current = s.get("new.base", {})
    base = plan.get("base", {})
    fields = ("hostname", "domain", "dns_servers", "search_domains")
    if any(current.get(k) != base.get(k) for k in fields):
        add(4, "软件", "设置主机名、DNS 和搜索域", target, {k: current.get(k) for k in fields}, {k: base.get(k) for k in fields}, "读回 config.network.dnsConfig", [])
    if current.get("ntp_servers") != base.get("ntp_servers") or not current.get("ntpd_running") or current.get("ntpd_policy") != "on":
        add(5, "软件", "设置 NTP、启动 ntpd 并设为随主机启动", target, current, {"ntp_servers": base.get("ntp_servers"), "ntpd_running": True, "ntpd_policy": "on"}, "读 dateTimeInfo、serviceInfo；QueryDateTime 与 vCenter 对时", [])
    if assigned_esxi_license_id(s) != plan.get("license_id"):
        add(6, "软件", "分配选定 ESXi 许可", target, ownership.get("esxi_license_id", "未分配"), plan.get("license_id", "待选择"), "QueryAssignedLicenses 精确核对目标实体", [])
    net = plan.get("network", {})
    verify_only = net.get("mode", "configure") == "verify_only"
    if net.get("switches"):
        add(7, "软件", "只核对已手工配置的交换机、上联和端口组；零写调用" if verify_only else "按规划配置交换机、上联、MTU、绑定和端口组；完全一致的配置沿用，不动管理网卡", target, s.get("new.network", {}), {"switches": effective_switches(plan), "uplinks": net.get("uplinks")}, "读回交换机、端口组、上联绑定；核对管理网络仍可达", [])
    for role, vmk in planned_vmks(plan):
        roles = service_roles(vmk, role)
        same = any(set(roles) <= set(service_roles(v)) and all(v.get(k) == vmk.get(k) for k in ("ip", "mask", "gateway", "mtu", "tcpip_stack", "portgroup")) for v in s.get("new.network", {}).get("vmks", []))
        if not same or verify_only:
            label = "、".join({"vmotion": "vMotion", "vsan": "vSAN"}.get(r, r) for r in roles)
            add(8, "软件", f"只核对 vmk 的 {label} 服务标记及参数；零写调用" if verify_only else f"创建一个 vmk 并打上 {label} 服务标记", target, "当前角色 vmk" if verify_only else "无完全一致的角色 vmk", vmk, "读回 vmk 参数和 VirtualNicManager 的 selectedVnic", [])
    if any(m["id"] == "management_migration" for m in manuals):
        add(9, "人工", "将管理网络迁至 vDS，软件读回核实", target, "标准交换机管理网络", "规划的 vDS 管理网络", "读管理 vmk 的 vDS 归属并复查管理连接", [])
    add(10, "软件", "最终检查；通过后自动进入第 11～13 步；新增需确认项等待确认", target, "配置已完成，尚未进入集群", "所有最终检查通过或已确认", "读回全部配置；新主机 vSAN/vMotion vmk 向每台现有节点大包 ping，不分片、IPv4 大小=MTU-28；对时、重新查询磁盘资格并重跑集群预检", [])
    add(11, "软件", "移入目标集群，保持维护模式，按需设置故障域", plan.get("target", {}).get("name", "目标集群"), "数据中心下独立主机／原空集群", {"cluster": plan.get("target", {}).get("id"), "maintenance": True, "fault_domain": plan.get("fault_domain")}, "读 cluster.host、parent、故障域及维护状态", [])
    add(12, "软件", "按确认方案创建 OSA 磁盘组", target, s.get("new.disk_groups", []), plan.get("disk_groups", []), "QueryDiskMappings 按设备标识逐组核对缓存盘和容量盘", [])
    add(13, "软件", "重新测试 vSAN 健康并核实加入结果", plan.get("target", {}).get("name", "目标集群"), "待核实", "成员正常、无网络分区、磁盘组正常", "仅本步骤一次健康重测；核对成员与磁盘组，注意主机仍在维护模式", [])
    add(14, "软件", "用户单独点击退出维护模式；建议业务低峰，退出后 DRS 可能迁入虚拟机、vSAN 可能再平衡", target, "维护模式", "退出维护模式", "runtime.inMaintenanceMode=False；观察 DRS 与 vSAN 状态", [], "② 单独点击退出维护模式")
    add(15, "软件", "扩容后验收并写入本模块记录", plan.get("target", {}).get("name", "目标集群"), "扩容前基线", "节点数、裸容量、健康、策略合规、重同步对比", "读缓存健康、容量、成员、磁盘组及策略合规；记录维护状态", [], "② 之后")
    return rows
