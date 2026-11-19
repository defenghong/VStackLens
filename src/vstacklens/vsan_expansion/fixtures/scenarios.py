from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta

from ..model import Snapshot, now
from ..planning import build_plan, planned_vmks
from ..planning.planner import effective_switches

SCENARIOS = {
    "standard": "可扩容 · 标准交换机",
    "vds": "可扩容 · vDS，管理网保留标准交换机",
    "management-vds": "管理网络需要人工迁移到 vDS",
    "confirmations": "Build、驱动、黄色健康及维护模式需确认",
    "version-disks": "阻断 · 版本不同且磁盘已有分区",
    "resync-objects": "阻断 · 重同步和不健康对象",
    "vxrail": "阻断 · VxRail",
    "stretched": "阻断 · 延伸集群",
    "two-node": "阻断 · 双节点集群",
    "esa": "阻断 · ESA",
    "license-owner": "阻断 · vSAN 许可不足且主机属于其他 vCenter",
    "read-failure": "部分读取失败 · 未能检查与关键项阻断",
    "shared-vmk": "共用 vmk · vMotion + vSAN 共用一个 IP",
    "verify-only": "手工网络已配好 · 只核对通过",
    "verify-mismatch": "手工网络有差异 · 只核对阻断",
}


def hardware(name: str, address: str) -> dict:
    return {"name": name, "address": address, "version": "8.0.3", "build": "24022510", "model": "PowerEdge R750",
            "uuid": "synthetic-" + name, "cpu_vendor": "intel", "cpu_model": "Intel Xeon Gold 6330",
            "cpu_packages": 2, "cpu_cores": 56, "memory_bytes": 512 * 1024**3}


def network(number: int, *, vds: bool = False, management_vds: bool = False, new: bool = False) -> dict:
    pnic_rows = [{"device": f"vmnic{i}", "link_up": True, "speed_mbps": 10000, "mac": f"02:00:00:00:{number:02x}:{i:02x}",
                  "driver": "ixgben", "driver_version": "1.15.1", "firmware": "20.5.13", "pci": f"0000:3b:00.{i}",
                  "model": "Intel X710", "switch": "vSwitch0" if i < 2 else "" if new else "vDS-Production" if vds else "vSwitch-Storage",
                  "management": i < 2, "neighbor": {"switch": "ToR-A" if i % 2 == 0 else "ToR-B", "port": f"Ethernet{number}/{i + 1}", "vlan": 10}}
                 for i in range(4)]
    mgmt_switch = "vDS-Management" if management_vds and not new else "vSwitch0"
    mgmt_type = "vds" if management_vds and not new else "vss"
    teaming = {"policy": "loadbalance_srcid", "active": ["uplink1", "uplink2"], "standby": [], "unused": []}
    management = {"name": mgmt_switch, "type": mgmt_type, "id": "dvs-21" if mgmt_type == "vds" else "vSwitch0", "version": "8.0.0" if mgmt_type == "vds" else None,
                  "mtu": 1500, "uplinks": [{"name": "uplink1", "nic": "vmnic0", "role": "active"}, {"name": "uplink2", "nic": "vmnic1", "role": "active"}],
                  "teaming": deepcopy(teaming), "portgroups": [{"name": "Management Network", "vlan": 10, "teaming": deepcopy(teaming)}]}
    management_vmk = {"device": "vmk0", "roles": ["management"], "ip": f"192.0.2.{10 + number}", "mask": "255.255.255.0", "gateway": "192.0.2.1",
                      "tcpip_stack": "defaultTcpipStack", "mtu": 1500, "portgroup": "Management Network", "switch": mgmt_switch, "switch_type": mgmt_type, "vlan": 10}
    if new:
        return {"pnics": pnic_rows, "switches": [management], "vmks": [management_vmk]}
    sw_name = "vDS-Production" if vds else "vSwitch-Storage"
    sw_type = "vds" if vds else "vss"
    switch = {"name": sw_name, "type": sw_type, "id": "dvs-20" if vds else sw_name, "version": "8.0.0" if vds else None, "mtu": 9000,
              "uplinks": [{"name": "uplink1", "nic": "vmnic2", "role": "active"}, {"name": "uplink2", "nic": "vmnic3", "role": "active"}], "teaming": deepcopy(teaming),
              "portgroups": [{"name": "vMotion", "vlan": 20, "teaming": deepcopy(teaming)}, {"name": "vSAN", "vlan": 30, "teaming": deepcopy(teaming)}]}
    vmks = [management_vmk]
    for role, third, vlan, label, device in (("vmotion", 20, 20, "vMotion", "vmk1"), ("vsan", 30, 30, "vSAN", "vmk2")):
        vmks.append({"device": device, "roles": [role], "ip": f"198.18.{third}.{10 + number}", "mask": "255.255.255.0", "gateway": "", "tcpip_stack": "defaultTcpipStack",
                     "mtu": 9000, "portgroup": label, "switch": sw_name, "switch_type": sw_type, "vlan": vlan})
    return {"pnics": pnic_rows, "switches": [management, switch], "vmks": vmks}


def disks(number: int) -> list[dict]:
    return [{"id": f"naa.6000synthetic{number:02d}{i:02d}", "vendor": "SYNTHETIC", "model": "SSD Cache 400G" if i == 0 else "SSD Capacity 1920G", "size_bytes": (400 if i == 0 else 1920) * 1024**3,
             "ssd": True, "serial": f"DEMO-{number:02d}-{i:02d}", "local": True, "eligible": True, "eligibility_state": "eligible", "reasons": [],
             "boot": False, "partitions": False, "vmfs": False, "claimed": False} for i in range(5)]


def base(name: str) -> dict:
    return {"hostname": name, "domain": "example.test", "dns_servers": ["192.0.2.53", "192.0.2.54"], "search_domains": ["example.test"],
            "ntp_servers": ["192.0.2.123"], "ntpd_running": True, "ntpd_policy": "on"}


def license_row(product: str) -> dict:
    return {"id": "demo-" + product, "product": product, "name": "vSAN Enterprise" if product == "vsan" else "vSphere Enterprise Plus",
            "version": "8.0", "unit": "cpu", "total": 20, "used": 6, "remaining": 14,
            "expires_at": (datetime.now(UTC) + timedelta(days=365)).isoformat(), "expiry_known": True, "evaluation": False,
            "capacity_known": True, "edition": "Enterprise Plus" if product == "esxi" else "Enterprise", "edition_key": "esx.enterprisePlus" if product == "esxi" else "vsan.enterprise",
            "features": {"vds": True} if product == "esxi" else None, "feature_info_known": product == "esxi",
            "existing_host_ids": ["host-11", "host-12", "host-13"] if product == "esxi" else [],
            "in_use_by": ["esxi01", "esxi02", "esxi03"] if product == "esxi" else []}


def load_scene(name: str) -> Snapshot:
    if name not in SCENARIOS:
        raise ValueError("未知离线场景：" + name)
    s = Snapshot({"mode": "offline", "scenario": name, "scenario_label": SCENARIOS[name], "vcenter": "vc.example.test", "username": "engineer@example.test", "new_host": "192.0.2.14"})
    def put(key, value):
        s.put(key, value, "离线合成场景／" + key)
    put("vc.about", {"version": "8.0.3", "build": "24022515", "instance_uuid": "synthetic-vcenter", "address": "vc.example.test"})
    put("vc.time", now())
    put("vc.evc_modes", [{"key": "intel-icelake", "vendor": "intel", "features": {"cpuid.sse42": "1"}}])
    put("vc.licenses", [license_row("esxi"), license_row("vsan")])
    put("cluster.identity", {"id": "domain-c8", "name": "vSAN-Production", "datacenter": "DC-Shanghai", "datacenter_id": "datacenter-2", "vsan_enabled": True, "vxrail": False, "stretched": False, "two_node": False, "esa": False})
    put("cluster.host_ids", ["host-11", "host-12", "host-13"])
    put("cluster.settings", {"evc": "intel-icelake", "auto_claim": False, "fault_domains": [], "encryption": False, "data_efficiency": "none", "all_flash": True})
    put("cluster.health", {"generated_at": now(), "overall": "green", "tests": [
        {"id": "clusterpartition", "name": "vSAN 集群网络分区", "status": "green"},
        {"id": "objecthealth", "name": "vSAN 对象健康", "status": "green"},
        {"id": "physdiskoverall", "name": "物理磁盘运行状态", "status": "green"}]})
    put("cluster.partition", {"partitioned": False})
    put("cluster.objects", {"categories": {"healthy": 320}})
    put("cluster.resync", {"count": 0, "bytes": 0, "eta_seconds": 0})
    put("cluster.disks", {"issues": []})
    put("cluster.capacity", {"total_bytes": 3 * 4 * 1920 * 1024**3, "used_bytes": 8 * 1024**4, "free_bytes": (3 * 4 * 1920 * 1024**3) - 8 * 1024**4, "used_percent": 35.56})
    put("cluster.vlcm", {"enabled": False})
    put("cluster.vsan_license", license_row("vsan"))
    put("cluster.ha", {"issues": []})
    put("cluster.alarms", [])
    put("cluster.policies", {"scope": "VM 与虚拟磁盘缓存合规", "items": [{"vm": "业务示例-01", "entity": "vm-home", "status": "compliant"}]})
    driver = {"nics": [{"device": f"vmnic{i}", "model": "Intel X710", "driver": "ixgben 1.15.1", "firmware": "20.5.13"} for i in range(4)],
              "hbas": [{"device": "vmhba2", "model": "PERC HBA355i", "driver": "lsi_msgpt35 19.00", "firmware": "16.17.00.00"}]}
    inventory_vmks = []
    for number in range(1, 4):
        prefix = f"host.host-{10 + number}"
        disk_rows = disks(number)
        put(prefix + ".identity", hardware(f"esxi0{number}", f"192.0.2.{10 + number}"))
        put(prefix + ".runtime", {"connection_state": "connected", "maintenance": False, "lockdown": "lockdownDisabled", "vms": []})
        put(prefix + ".base", base(f"esxi0{number}"))
        net = network(number, vds=name in ("vds", "management-vds"), management_vds=name == "management-vds")
        if name == "shared-vmk":
            net["vmks"] = [v for v in net["vmks"] if v["roles"] != ["vmotion"]]
            next(v for v in net["vmks"] if "vsan" in v["roles"])["roles"] = ["vmotion", "vsan"]
        put(prefix + ".network", net)
        inventory_vmks.extend({**v, "host_id": f"host-{10 + number}", "host": f"esxi0{number}"} for v in net["vmks"])
        put(prefix + ".drivers", deepcopy(driver))
        put(prefix + ".esxi_license", license_row("esxi"))
        put(prefix + ".disks", disk_rows)
        put(prefix + ".disk_groups", [{"cache": disk_rows[0], "capacity": disk_rows[1:]}])
        put(prefix + ".vsan", {"enabled": True, "member": True, "uuid": "synthetic-vsan-cluster",
                               "status": {"nodeUuid": f"synthetic-node-{number}", "memberUuid": [f"synthetic-node-{n}" for n in range(1, 4)]}})
    put("vc.inventory", {"datacenters": [{"id": "datacenter-2", "name": "DC-Shanghai", "clusters": [{"id": "domain-c8", "name": "vSAN-Production", "host_count": 3, "vsan_enabled": True}]}], "vmks": inventory_vmks})
    put("new.connection", {"connected": True, "username": "root", "address": "192.0.2.14"})
    put("new.identity", hardware("esxi04", "192.0.2.14"))
    put("new.runtime", {"connection_state": "connected", "maintenance": False, "lockdown": "lockdownDisabled", "vms": []})
    put("new.base", base("esxi04"))
    put("new.network", network(4, new=True))
    put("new.drivers", deepcopy(driver))
    put("new.disks", disks(4))
    put("new.disk_groups", [])
    put("new.vsan", {"enabled": False, "member": False, "uuid": ""})
    put("new.ownership", {"owner": "none", "location": "standalone", "management_server_ip": "", "inventory_host_id": "", "cluster_vm_count": 0})
    put("new.cpu_features", {"evc_mode": "intel-icelake", "evc_compatible": True, "features": {"cpuid.sse42": "1"}})
    put("new.time", now())
    put("new.dns_resolution", {"source": "本机解析（合成演练）", "consistent": True, "forward": ["192.0.2.14"], "reverse": ["esxi04.example.test"]})
    if name == "confirmations":
        s.get("new.identity")["build"] = "23900000"
        s.get("new.drivers")["nics"][2]["driver"] = "ixgben 1.14.2"
        s.get("host.host-12.runtime")["maintenance"] = True
        s.get("cluster.health")["tests"].append({"id": "hcldb", "name": "硬件兼容库过旧", "status": "yellow"})
        s.get("cluster.health")["overall"] = "yellow"
    elif name == "version-disks":
        s.get("new.identity")["version"] = "7.0.3"
        for d in s.get("new.disks"):
            d.update(eligible=False, partitions=True, eligibility_state="ineligible", reasons=["已有分区"])
    elif name == "resync-objects":
        put("cluster.resync", {"count": 12, "bytes": 156 * 1024**3, "eta_seconds": 2400})
        put("cluster.objects", {"categories": {"healthy": 307, "reduced-availability-with-no-rebuild": 12, "inaccessible": 1}})
    elif name in ("vxrail", "stretched", "two-node", "esa"):
        s.get("cluster.identity")[{"vxrail": "vxrail", "stretched": "stretched", "two-node": "two_node", "esa": "esa"}[name]] = True
    elif name == "license-owner":
        s.get("cluster.vsan_license").update(total=6, used=6, remaining=0)
        s.get("new.ownership").update(owner="other", management_server_ip="192.0.2.250")
    elif name == "read-failure":
        s.failed("cluster.vlcm", ["GET /api/esx/settings/clusters/domain-c8/enablement/software"], "HTTP 403 Forbidden", "读取映像管理状态的权限不足")
        s.failed("new.drivers", ["PowerCLI Get-EsxCli -V2"], "Hardware data unavailable", "驱动和固件信息未返回")
        s.failed("new.vsan", ["HostVsanSystem.QueryHostStatus"], "NoPermission", "无法确认旧 vSAN 归属，按要求阻断")
    elif name in ("verify-only", "verify-mismatch"):
        s.origin["network_mode"] = "verify_only"
        p = example_plan(s)
        new_network = s.get("new.network")
        new_network["switches"].extend(effective_switches(p))
        for uplink in p["network"]["uplinks"]:
            next(n for n in new_network["pnics"] if n["device"] == uplink["selected_nic"])["switch"] = uplink["switch"]
        for index, (_, vmk) in enumerate(planned_vmks(p), 1):
            new_network["vmks"].append({**deepcopy(vmk), "device": f"vmk{index}"})
        if name == "verify-mismatch":
            next(v for v in new_network["vmks"] if "vsan" in v["roles"])["vlan"] = 31
            next(pg for sw in new_network["switches"] for pg in sw.get("portgroups", []) if pg.get("name") == "vSAN")["vlan"] = 31
    s.origin["expected_block_codes"] = {"version-disks": ["H-03", "H-09", "H-14", "P-05", "P-09"], "resync-objects": ["C-06", "C-07"], "vxrail": ["C-01"], "stretched": ["C-01"], "two-node": ["C-01"], "esa": ["C-01"], "license-owner": ["C-13", "H-02"], "read-failure": ["H-04"]}.get(name, [])
    s.origin["expected_confirm_codes"] = {"confirmations": ["C-03", "C-04", "H-03", "H-07"], "read-failure": ["C-11", "H-07", "H-08"]}.get(name, [])
    if name == "version-disks":
        s.origin["expected_confirm_codes"] = ["P-06"]
    s.origin["expected_unavailable_codes"] = {"read-failure": ["C-11", "H-04", "H-07", "H-08"]}.get(name, [])
    if name == "verify-only":
        s.origin["expected_confirm_codes"] = ["P-08"]
    elif name == "verify-mismatch":
        s.origin["expected_block_codes"] = ["P-08", "N-02/vSwitch-Storage/vSAN", "N-04/vsan"]
    s.origin["expected_checks_scope"] = "C/H/P，规划使用演练提供的两个示例 IP；未能检查包含critical阻断项"
    return s


def example_plan(s: Snapshot) -> dict:
    """Offline scene includes example user inputs, not automatic live IP filling."""
    plan = build_plan(s)
    plan["network"]["mode"] = s.origin.get("network_mode", "configure")
    for key, row in planned_vmks(plan):
        row["ip"] = f"198.18.{20 if key == 'vmotion' else 30}.14"
    return plan
