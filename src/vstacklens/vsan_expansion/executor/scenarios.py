"""Named, reproducible simulation flows, including recovery checkpoints."""
from __future__ import annotations

import hashlib
from copy import deepcopy
from pathlib import Path

from ..fixtures import example_plan, load_scene
from ..model import Snapshot
from ..planning import build_plan
from ..store.repository import read_json

SCENARIOS = {
    "standard": ("standard", "", "标准交换机全流程"),
    "vds": ("vds", "", "vDS 全流程"),
    "management-vds": ("management-vds", "", "人工迁移管理网络后继续"),
    "shared-vmk": ("shared-vmk", "", "一个 vmk、一个 IP、双服务标记"),
    "verify-only": ("verify-only", "", "手工配网一致，7／8 零写"),
    "verify-mismatch": ("verify-mismatch", "", "手工配网不一致，列差异阻断"),
    "already-managed": ("standard", "", "新主机已在本 vCenter，跳过登记"),
    "timeout-added": ("standard", "timeout-added", "登记超时但实际成功，重试不重复写"),
    "network-failure": ("standard", "network-failure", "端口组子步骤失败后重试"),
    "mtu": ("standard", "mtu", "最终检查大包不通、小包通"),
    "final-confirm": ("standard", "final-confirm", "最终检查新增需确认项"),
    "diskgroup-failure": ("standard", "diskgroup-failure", "建组失败，入集群后禁止一键撤销"),
    "rollback": ("standard", "", "第 8 步后暂停并确认模拟撤销"),
    "unauthorized-method": ("standard", "", "表外方法拦截"),
    "unauthorized-host": ("standard", "", "现有节点写操作拦截"),
    "readback-mismatch": ("standard", "readback-mismatch", "成功响应但读回不符"),
    "host-disconnected": ("standard", "host-disconnected", "写后新主机失联"),
    "maintenance-lost-step8": ("standard", "maintenance-lost-step8", "第 8 步中途人工退出维护模式"),
}


def load_simulation(name="standard", archive=None, fault=None, vmk_ips=None):
    if name not in SCENARIOS:
        raise ValueError("未知模拟演练场景：" + name)
    base, preset_fault, _ = SCENARIOS[name]
    if archive:
        s = Snapshot.from_dict(read_json(archive))
        s.origin = {**s.origin, "mode": "simulation", "simulation_source": str(archive), "simulation": True}
        # Legacy archives cannot prove a missing license assignment. A test-only
        # assertion may supplement an exact hashed fixture, never a live plan.
        supplement = Path(archive).with_name("simulation-evidence.json")
        if supplement.exists():
            evidence = read_json(supplement)
            matches = (evidence.get("simulation_only") is True
                       and evidence.get("archive_sha256") == hashlib.sha256(Path(archive).read_bytes()).hexdigest()
                       and evidence.get("vcenter_instance_uuid") == s.get("vc.about", {}).get("instance_uuid")
                       and evidence.get("new_host_uuid") == s.get("new.identity", {}).get("uuid")
                       and evidence.get("new_host_address") == s.origin.get("new_host")
                       and evidence.get("new_host_id") == s.get("new.ownership", {}).get("inventory_host_id"))
            if matches:
                row = next((r for r in s.get("vc.licenses", []) if r.get("id") == evidence.get("license_id") and r.get("name") == evidence.get("license_name") and r.get("version") == evidence.get("license_version") and r.get("edition") == evidence.get("license_edition")), None)
                if row is None:
                    raise ValueError("模拟旁证与许可库存的名称／版本／版次不匹配")
                asserted = deepcopy(row)
                asserted["assigned_entity_ids"] = [evidence["new_host_id"]]
                source = "模拟旁证：用户提供事实，非存档SDK读取"
                s.put("new.esxi_license", asserted, source)
                own = deepcopy(s.get("new.ownership", {}))
                own["esxi_license_id"] = row["id"]
                s.put("new.ownership", own, source)
                s.origin["simulation_evidence"] = {"file": supplement.name, "source": source, "archive_sha256": evidence["archive_sha256"]}
        plan = build_plan(s)
        for row in plan.get("network", {}).get("vmks", {}).values():
            row["ip"] = row.get("suggested_ip", "")
    else:
        s = load_scene(base)
        plan = example_plan(s)
    if name == "already-managed":
        s.get("new.ownership").update(owner="this", location="standalone", inventory_host_id="host-new-registered", management_server_ip="192.0.2.100")
    if plan.get("target") and s.get("cluster.settings", {}).get("fault_domains"):
        plan["fault_domain"] = s.get("cluster.settings")["fault_domains"][0]["name"]
    for key, value in (vmk_ips or {}).items():
        if key not in plan.get("network", {}).get("vmks", {}):
            raise ValueError("规划中没有这个 vmk：" + key)
        plan["network"]["vmks"][key]["ip"] = value
    return s, plan, fault or preset_fault
