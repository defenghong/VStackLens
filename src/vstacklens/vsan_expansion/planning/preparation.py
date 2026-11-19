"""Shared preparation data, human attestations and read-only probe evidence."""
from copy import deepcopy

from ..model import digest, now

REQUIRED = "required"
RECOMMENDED = "recommended"
PARTIES = ("客户", "工程师")
DNS_WARNING = "未配置 DNS 时，域内或跨域按域名访问可能出现问题。"
DNS_HINT = "本机解析仅作提示，请在客户 DNS 验证"
DONE = ("verified", "manual", "manual_confirmed")


def fqdn(plan):
    base = plan.get("base", {})
    host, domain = (str(base.get(k) or "").strip().strip(".") for k in ("hostname", "domain"))
    if not host: return ""
    return host if not domain or host.lower().endswith("." + domain.lower()) else ".".join(v for v in (host, domain) if v)


def dns_hint(snapshot, plan):
    result = snapshot.get("new.dns_resolution", {})
    if result.get("hostname") != fqdn(plan) or result.get("address") != plan.get("new_host"):
        return "尚未解析当前规划值。" + DNS_HINT
    forward = "、".join(result.get("forward") or []) or "未取得结果"
    reverse = "、".join(result.get("reverse") or []) or "未取得结果"
    status = "一致" if result.get("consistent") is True else "不一致或未能核实"
    return f"本机正向 {forward}，反向 {reverse}。与规划{status}。{DNS_HINT}"


def address_table(snapshot, plan):
    from .planner import network_template
    template = network_template(snapshot, plan.get("template_host", ""))
    peers, reference = snapshot.get("cluster.host_ids", []), template.get("host_id", "")
    reference_name = snapshot.get(f"host.{reference}.identity", {}).get("name") or reference or "未能读取"
    rows = []
    def add(key,title,value,reference_value,values,*,customer=False,readonly=False,detail=""):
        changed = not customer and not readonly and value != reference_value
        count = sum(v == reference_value for v in values)
        source = "用户修改" if changed else "客户填写（新主机独有）" if customer else "主机控制台预先配置；软件用它连接" if readonly else "未能读取参考值，请核对" if reference_value is None else f"来自现有节点 {reference_name}（{count} 台一致）"
        rows.append({"id":key,"label":title,"value":deepcopy(value),"source":source,"source_kind":"modified" if changed else "customer" if customer else "console" if readonly else "existing",
                     "source_host":reference if not customer and not readonly else "", "consistent_hosts":count if not customer and not readonly else None,"editable":not readonly,"detail":detail})
    management = [v for v in snapshot.get("new.network", {}).get("vmks", []) if "management" in v.get("roles", [])]
    actual = "；".join(f"{v.get('device')} {v.get('ip')}/{v.get('mask')}，网关 {v.get('gateway') or '无'}，VLAN {v.get('vlan')}，MTU {v.get('mtu')}，上联交换机 {v.get('switch')}" for v in management) or "未能读取管理 vmk，请先在主机控制台配好"
    add("management.ip","管理 IP（只读）",plan.get("new_host"),None,[],readonly=True,detail=actual)
    for key,title in (("hostname","主机名"),("domain","域名"),("dns_servers","DNS 服务器"),("search_domains","搜索域"),("ntp_servers","NTP 服务器")):
        add("base."+key,title,plan.get("base", {}).get(key),snapshot.get(f"host.{reference}.base", {}).get(key),[snapshot.get(f"host.{h}.base", {}).get(key) for h in peers],customer=key in ("hostname","domain"))
    for key,row in plan.get("network", {}).get("vmks", {}).items():
        roles = set(row.get("roles") or [key])
        values = [next((v for v in snapshot.get(f"host.{h}.network", {}).get("vmks", []) if roles <= set(v.get("roles", []))),{}) for h in peers]
        ref = next((v for v in template.get("vmks", []) if roles <= set(v.get("roles", []))),{})
        title = " + ".join({"vsan":"vSAN","vmotion":"vMotion"}.get(v,v) for v in row.get("roles") or [key])
        for field,label in (("ip","IP"),("mask","掩码"),("gateway","网关"),("vlan","VLAN"),("mtu","MTU")):
            add(f"vmk.{key}.{field}",title+" "+label,row.get(field),ref.get(field),[v.get(field) for v in values],customer=field=="ip")
    return rows


def preparation_tasks(snapshot, plan):
    address = plan.get("new_host", "")
    base = plan.get("base", {})
    observed_base = snapshot.get("new.base", {})
    network = snapshot.get("new.network", {})
    planned_network = plan.get("network", {})
    service_vmks = planned_network.get("vmks", {})
    management_fields = ("device", "ip", "mask", "gateway", "vlan", "mtu", "portgroup", "switch", "switch_type", "tcpip_stack")
    management = sorted(
        ({k: row.get(k) for k in management_fields} for row in network.get("vmks", []) if "management" in row.get("roles", [])),
        key=lambda row: row.get("device") or "",
    )
    management_switches = {row["switch"] for row in management}
    actual_uplinks = sorted({
        uplink["nic"] for sw in network.get("switches", []) if sw.get("name") in management_switches
        for uplink in sw.get("uplinks", []) if uplink.get("nic")
    } | {nic["device"] for nic in network.get("pnics", []) if nic.get("management") and nic.get("device")})
    planned_uplinks = sorted(
        ({k: row.get(k) for k in ("slot", "selected_nic", "role")}
         for row in planned_network.get("uplinks", []) if row.get("switch") in management_switches),
        key=lambda row: row["slot"] or "",
    )
    tasks = []

    def add(key, tier, action, current, impact, how, context, verification="manual:客户或工程师确认"):
        tasks.append({"id": key, "stage": "before", "tier": tier, "target": address or "新主机", "action": action,
                      "current": current, "why": impact, "how": how, "verification": verification, "planned_values": deepcopy(context)})

    def servers(values):
        return "未能读取" if values is None else "、".join(values) or "未配置"

    actual = "。".join(
        f"{v['device']} {v['ip']}/{v['mask']}，网关 {v['gateway'] or '无'}，VLAN {v['vlan']}，MTU {v['mtu']}，交换机 {v['switch']}"
        for v in management
    ) or "未能读取管理 vmk"
    add("management_network", REQUIRED, "确认管理网络已在控制台配置",
        f"{actual}。读到的管理上联：{'、'.join(actual_uplinks) or '未能读取'}。",
        "管理网络不通会影响软件连接新主机及 vCenter 管理。",
        "请在主机控制台核对管理 IP、掩码、网关、VLAN 和管理上联网卡。软件使用管理 IP 连接。",
        {"management_ip": address, "observed_management": management, "observed_uplinks": actual_uplinks, "planned_uplinks": planned_uplinks})
    add("dns_records", REQUIRED, "确认 DNS 正向（A）和反向（PTR）记录",
        f"新主机当前名称 {fqdn({'base': observed_base}) or '未能读取'}，当前 DNS {servers(observed_base.get('dns_servers'))}。",
        DNS_WARNING,
        f"按规划名称 {fqdn(plan) or '未填写'}、管理 IP {address or '未填写'}添加 A 和 PTR 记录。"
        f"请核对主机使用的 DNS 与规划 {servers(base.get('dns_servers'))} 一致。",
        {"management_ip": address, **{key: base.get(key) for key in ("hostname", "domain", "dns_servers", "search_domains")}})

    service_addresses = {}
    probe_states = []
    for key, row in service_vmks.items():
        ip = row.get("ip")
        probe = plan.get("probe_results", {}).get(key, {})
        if probe.get("ip") != ip:
            probe = {}
        service_addresses[key] = {k: row.get(k) for k in ("ip", "mask", "vlan", "switch", "portgroup", "tcpip_stack")}
        service_addresses[key]["probe"] = {k: probe.get(k) for k in ("reply", "packets", "source_host", "source_vmk", "at")}
        reply = probe.get("reply")
        status = "探测有回应" if reply is True else "探测无回应" if reply is False and probe.get("packets") == 3 else "无有效探测结果"
        probe_states.append(f"{key} {ip or '未填写'}，{status}")
    add("address_availability", REQUIRED, "确认 vSAN / vMotion 地址未被占用",
        "。".join(probe_states) or "尚无服务地址规划", "地址冲突会导致 vSAN 或 vMotion 通信异常。",
        "已完成 3 包探测且无回应时可自动核实。未探测或无法探测的地址，请客户或工程师核对。",
        {"service_addresses": service_addresses}, verification="address_probe")

    management_route = [{k: row[k] for k in ("ip", "mask", "gateway", "vlan")} for row in management]
    add("ntp_reachability", RECOMMENDED, "建议确认 NTP 服务器可达",
        f"新主机当前 NTP {servers(observed_base.get('ntp_servers'))}，规划 NTP {servers(base.get('ntp_servers'))}。",
        "时间无法同步会影响 vCenter 与新主机的时间一致性。",
        "从新主机所在网络核对规划 NTP 的可达性。软件第 5 步会按确认后的方案配置。",
        {"management_ip": address, "management_route": management_route, "ntp_servers": base.get("ntp_servers")})
    vc = snapshot.origin.get("vcenter", "")
    netmask = next((v["mask"] for v in management if v["ip"] == address), None)
    add("cross_subnet_access", RECOMMENDED, "建议确认跨网段访问",
        f"新主机管理地址 {address or '未填写'}，掩码 {netmask or '未能读取'}，vCenter {vc or '未能读取'}。",
        "跨网段所需端口不通时，vCenter 可能无法管理新主机。",
        "如新主机与 vCenter 不在同一网段，请确认防火墙放行 443、902。",
        {"management_ip": address, "vcenter": vc, "management_route": management_route})
    actual_vmotion = [row for row in network.get("vmks", []) if "vmotion" in row.get("roles", [])]
    planned_vmotion = {key: {k: row.get(k) for k in ("ip", "mask", "gateway", "tcpip_stack")}
                       for key, row in service_vmks.items() if "vmotion" in (row.get("roles") or [key])}
    gateways = "、".join(str(row["gateway"] or "未规划") for row in planned_vmotion.values()) or "未规划"
    add("vmotion_gateway", RECOMMENDED, "建议确认 vMotion 跨网段网关",
        ("。".join(f"读到 {v.get('device')} 的网关 {v.get('gateway') or '无'}" for v in actual_vmotion)
         or "未读到新主机的 vMotion vmk") + f"。规划网关 {gateways}。",
        "缺少正确的路由会影响跨网段 vMotion。",
        "需要跨网段 vMotion 时，请核对网关及 TCP/IP 栈。",
        {"vmotion": planned_vmotion})
    return tasks


def manual_fingerprint(snapshot, task, findings=()):
    verification, evidence = task["verification"], None
    if verification.startswith("check:"):
        finding = next((f for f in findings if f.code == verification[6:]),None)
        evidence = finding.fingerprint if finding else "missing"
    elif verification.startswith("disk:"):
        evidence = next((d for d in snapshot.get("new.disks", []) if d["id"] == verification[5:]),None)
    elif verification == "license":
        evidence = snapshot.get("vc.licenses")
    elif verification == "management_vds":
        evidence = [snapshot.get("new.network"),snapshot.get("new.connection")]
    return digest([task,evidence])


def automatic_state(snapshot, plan, task, findings=()):
    if task["verification"] != "address_probe": return None
    if any(f.code.startswith("P-02") and f.grade == "block" for f in findings): return None
    vmks, probes = plan.get("network", {}).get("vmks", {}), plan.get("probe_results", {})
    if not vmks or not all(row.get("ip") and probes.get(key, {}).get("ip") == row["ip"] and probes[key].get("reply") is False and probes[key].get("packets") == 3 and probes[key].get("at") for key,row in vmks.items()): return None
    return {"status":"verified","automatic":True,"label":"已核实（占用探测无回应）","confirmation_party":None,"operator":"软件自动核实","at":max(str(probes[key]["at"]) for key in vmks),"note":"","detail":"已按规划 IP 完成 3 包占用探测；无回应不等于绝对无人使用。","fingerprint":manual_fingerprint(snapshot,task,findings)}


def attestation_valid(snapshot, task, state, findings=()):
    return state.get("status") in DONE and state.get("fingerprint") == manual_fingerprint(snapshot,task,findings) and state.get("confirmation_party") in PARTIES and bool(str(state.get("operator") or "").strip()) and bool(state.get("at"))


def checklist(snapshot, plan, findings, states, tasks=None):
    from .planner import manual_steps
    result = []
    for task in manual_steps(snapshot,plan,findings) if tasks is None else tasks:
        auto = automatic_state(snapshot,plan,task,findings)
        supplied = states.get(task["id"], {})
        valid = bool(auto) or attestation_valid(snapshot,task,supplied,findings)
        state = deepcopy(auto or supplied) if valid else {"status":"pending","label":"未确认（建议项）" if task.get("tier") == RECOMMENDED else "待确认","confirmation_party":None,"operator":"","at":"","note":""}
        row = {**deepcopy(task),"confirmation":state,"satisfied":valid}
        if task["id"] == "dns_records": row["software_hint"] = dns_hint(snapshot,plan)
        result.append(row)
    return result


def missing_required(rows):
    return [row for row in rows if row["stage"] == "before" and row.get("tier",REQUIRED) == REQUIRED and not row["satisfied"]]
