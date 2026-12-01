"""In-memory state transitions with a scope/step allowlist and fault injection."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict

from ..model import Snapshot, clean, digest, now
from ..read_status import comparable_read_value
from .fingerprints import ordered_network
from .maintenance import MAINTENANCE_REQUIRED, require_maintenance, requires_maintenance
from .operations import Operation, OperationError, WHITELIST


def state_fingerprint(snapshot: Snapshot) -> str:
    return digest(simulation_state(snapshot))


def simulation_state(snapshot: Snapshot, unread=frozenset()) -> dict:
    result = {}
    for key, row in snapshot.reads.items():
        if key in unread:
            continue
        value = comparable_read_value(key, row.value, unread)
        result[key] = {"value": ordered_network(value) if key.endswith(".network") else value,
                       "status": row.status, "error": row.error}
    return result


class SimulatedEnvironment:
    is_live = False
    def __init__(self, snapshot: Snapshot, plan: dict, fault: str | None = None):
        self.snapshot = Snapshot.from_dict(snapshot.to_dict())
        self.snapshot.origin = {**self.snapshot.origin, "mode": "simulation", "simulation": True}
        self.plan = deepcopy(plan)
        self.new_id = snapshot.get("new.ownership", {}).get("inventory_host_id") or "sim-host-new"
        self.scope = snapshot.get("new.identity", {}).get("uuid") or snapshot.origin.get("new_host")
        if not self.scope:
            raise ValueError("模拟环境缺少新主机身份")
        self.fault = fault or ""
        if self.fault not in ("", "network-failure", "diskgroup-failure", "readback-mismatch", "timeout-added", "host-disconnected", "mtu", "final-confirm", "disk-changed", "health-red", "maintenance-lost-step8") and not self.fault.startswith("step:"):
            raise ValueError("未知模拟故障：" + self.fault)
        self.faults_fired: set[str] = set()
        self.log: list[dict] = []
        self.external_events: list[dict] = []
        self.health_retests = 0

    def read(self) -> Snapshot:
        return Snapshot.from_dict(self.snapshot.to_dict())

    def undo_step(self, before, after, step, operator, created=None):
        sources = {c["source"] for entry in self.log if entry["step"] == step for c in entry.get("changes", []) if c["source"].startswith("new.")}
        if sources and all(self.snapshot.get(key) == before.get(key) for key in sources):
            return {"undo_method": "模拟读回已撤销，无重复写", "changes": [], "already_restored": True}
        if requires_maintenance(step, "undo"):
            require_maintenance(self.snapshot.get("new.runtime", {}).get("maintenance"))
        return self.restore_simulation(before, step, operator, after=after)

    def enter_final_checks(self):
        if self.fault == "final-confirm" and self.fault not in self.faults_fired:
            self.faults_fired.add(self.fault)
            self.snapshot.get("cluster.alarms").append({"name": "模拟新增告警", "object": self.plan["target"]["name"], "status": "red", "time": now()})

    def read_disks_before_creation(self):
        if self.fault == "disk-changed" and self.fault not in self.faults_fired:
            self.faults_fired.add(self.fault)
            selected = self.plan["disk_groups"][0]["cache"]
            next(d for d in self.snapshot.get("new.disks") if d["id"] == selected)["eligible"] = False
        return self.read().get("new.disks", [])

    def restore_simulation(self, snapshot: Snapshot, step: int, operator: str, after=None):
        if self.snapshot.get("new.ownership", {}).get("location") == "target_cluster":
            raise PermissionError("已进入 vSAN 集群，禁止模拟一键撤销")
        before = self.read()
        after = after or before
        restored = self.read()
        own_sources = {c["source"] for entry in self.log if entry["step"] == step for c in entry.get("changes", []) if c["source"].startswith("new.")}
        for key in own_sources:
            restored.put(key, undo_value(before.get(key), snapshot.get(key), after.get(key)), "模拟撤销读回")
        self.snapshot = restored
        row = {"at": now(), "step": step, "operator": operator, "undo_method": "模拟快照恢复（非 SDK 写调用）", "changes": self.diff(before, self.snapshot), "status": "completed"}
        self.external_events.append(row)
        return row

    def _guard(self, op: Operation) -> None:
        policy = WHITELIST.get(op.method)
        if not policy or op.step not in policy[1] or op.target.get("type") != policy[0]:
            raise OperationError("SimulatedPermissionDenied: method/type/step outside allowlist", "方法、对象类型或步骤不在认可白名单中")
        if op.target.get("host") != self.scope:
            raise OperationError("SimulatedPermissionDenied: target is not the new host", "禁止对现有节点或其他主机操作")
        kind = policy[0]
        allowed_id = self.scope
        if kind == "Folder":
            allowed_id = str(self.plan.get("target", {}).get("datacenter_id")) + "/hostFolder"
        elif kind in ("ClusterComputeResource", "VsanVcClusterConfigSystem", "VsanVcClusterHealthSystem"):
            allowed_id = self.plan.get("target", {}).get("id")
        elif kind == "DistributedVirtualSwitch":
            if op.target.get("id") not in {s.get("id") or s.get("name") for s in self.plan.get("network", {}).get("switches", []) if s.get("type") == "vds"}:
                raise OperationError("SimulatedPermissionDenied: unexpected vDS", "不是规划中的 vDS")
            allowed_id = op.target.get("id")
        if op.target.get("id") != allowed_id:
            raise OperationError("SimulatedPermissionDenied: object identifier mismatch", "目标对象标识与已确认方案不一致")
        p = op.parameters
        def deny(message):
            raise OperationError("SimulatedPermissionDenied: " + message, "参数超出已确认方案或新主机的安全范围：" + message)
        if op.step in (7, 8) and self.plan.get("network", {}).get("mode") == "verify_only":
            deny("verify_only forbids network writes")
        if op.step in (2, 3, 14) and p:
            deny("unexpected parameters")
        if op.step == 4 and p.get("base") != {k: self.plan.get("base", {}).get(k) for k in ("hostname", "domain", "dns_servers", "search_domains")}:
            deny("DNS fields differ from plan")
        if op.step == 5:
            if "HostServiceSystem." in op.method and (p.get("service") != "ntpd" or "policy" in p and p["policy"] != "on"):
                deny("only ntpd is permitted")
            if "ntp_servers" in p and p["ntp_servers"] != self.plan.get("base", {}).get("ntp_servers"):
                deny("NTP differs from plan")
        if op.step == 6 and p.get("license_id") != self.plan.get("license_id"):
            deny("license differs from plan")
        if op.step == 7:
            network = self.snapshot.get("new.network", {})
            management = [v for v in network.get("vmks", []) if "management" in v.get("roles", [])]
            mgmt_switches = {v.get("switch") for v in management}
            mgmt_pgs = {v.get("portgroup") for v in management}
            mgmt_nics = {n["device"] for n in network.get("pnics", []) if n.get("management")}
            selected = p.get("switch", {})
            if selected:
                if selected.get("name") not in {v.get("name") for v in self.plan.get("network", {}).get("switches", [])}:
                    deny("unplanned switch")
                current = next((v for v in network.get("switches", []) if v.get("name") == selected.get("name")), {})
                from ..planning.planner import switch_values
                if selected.get("name") in mgmt_switches and switch_values(current) != switch_values(selected):
                    deny("management switch cannot change")
                used = {u.get("nic") for u in selected.get("uplinks", [])}
                if selected.get("name") not in mgmt_switches and used & mgmt_nics:
                    deny("management uplink cannot be moved")
            if "portgroup" in p:
                pg = p["portgroup"]
                if pg.get("name") in mgmt_pgs:
                    deny("management portgroup cannot change")
                from ..planning.planner import effective_switches
                sw = next((v for v in effective_switches(self.plan) if v.get("name") == p.get("switch_name")), {})
                if pg not in sw.get("portgroups", []):
                    deny("unplanned portgroup")
        if op.step == 8:
            row = self.plan.get("network", {}).get("vmks", {}).get(p.get("key"), {})
            if not row or "management" in row.get("roles", []):
                deny("unplanned vmk")
            if "vmk" in p and p["vmk"] != row:
                deny("vmk differs from plan")
            if "role" in p and (p["role"] not in (row.get("roles") or [p.get("key")]) or p.get("ip") != row.get("ip")):
                deny("unplanned vmk service tag")
            if any("management" in v.get("roles", []) and v.get("ip") == row.get("ip") for v in self.snapshot.get("new.network", {}).get("vmks", [])):
                deny("management vmk cannot change")
        if op.step == 11 and p and p != {"fault_domain": self.plan.get("fault_domain")}:
            deny("only planned fault domain is permitted")
        if op.step == 12 and op.parameters.get("group") not in self.plan.get("disk_groups", []):
            raise OperationError("SimulatedPermissionDenied: unapproved disk selection", "磁盘必须属于已确认的组规划")
        if op.step == 13 and (op.parameters.get("fetchFromCache") is not False or self.health_retests):
            raise OperationError("SimulatedPermissionDenied: health retest limited to once", "仅第 13 步允许一次模拟健康复测")

    def apply(self, op: Operation) -> dict:
        if (self.fault == "maintenance-lost-step8" and op.step == 8 and self.fault not in self.faults_fired
                and any(entry["step"] == 8 and entry["status"] == "completed" for entry in self.log)):
            self.faults_fired.add(self.fault)
            self.snapshot.get("new.runtime")["maintenance"] = False
            self.external_events.append({"at": now(), "step": 8, "event": "模拟人工在两次写调用之间退出维护模式"})
        before = self.read()
        entry = {"at": now(), **asdict(op), "status": "running", "task": f"sim-{len(self.log) + 1}"}
        self.log.append(entry)
        try:
            self._guard(op)
            if requires_maintenance(op.step, op.direction):
                require_maintenance(self.snapshot.get("new.runtime", {}).get("maintenance"))
            if self.fault.startswith("step:") and self.fault not in self.faults_fired:
                parts = self.fault.split(":", 2)
                if len(parts) >= 2 and parts[1] == str(op.step) and (len(parts) < 3 or op.substep.startswith(parts[2])):
                    self.faults_fired.add(self.fault)
                    raise OperationError("SimulatedInjectedFailure", "模拟指定步骤／子步骤失败", entry["task"])
            if self.fault == "network-failure" and op.step == 7 and op.substep.startswith("端口组") and self.fault not in self.faults_fired:
                self.faults_fired.add(self.fault)
                raise OperationError("SimulatedNetworkError: portgroup operation failed", "模拟端口组子步骤失败", entry["task"])
            if self.fault == "diskgroup-failure" and op.step == 12 and self.fault not in self.faults_fired:
                self.faults_fired.add(self.fault)
                raise OperationError("SimulatedDiskError: disk group creation failed", "模拟磁盘组创建失败", entry["task"])
            if self.fault == "readback-mismatch" and op.step == 8 and self.fault not in self.faults_fired:
                self.faults_fired.add(self.fault)
                entry["injected"] = "返回成功但不应用变更"
            else:
                self._transition(op)
            self._sync_inventory()
            if self.fault == "timeout-added" and op.step == 2 and self.fault not in self.faults_fired:
                self.faults_fired.add(self.fault)
                raise OperationError("SimulatedTimeout: task result unknown", "任务超时，但模拟主机实际已加入；重试前必须读回", entry["task"])
            if self.fault == "host-disconnected" and op.step == 7 and self.fault not in self.faults_fired:
                self.faults_fired.add(self.fault)
                self.snapshot.get("new.runtime")["connection_state"] = "disconnected"
                raise OperationError("SimulatedConnectionError: new host disconnected", "模拟新主机失联", entry["task"])
            entry.update(status="completed", completed_at=now())
            return {"task": entry["task"], "status": "completed"}
        except OperationError as exc:
            rejected = "PermissionDenied" in exc.raw or exc.raw == MAINTENANCE_REQUIRED
            entry.update(status="rejected" if rejected else "failed", error=exc.raw, explanation=exc.explanation, completed_at=now())
            raise
        finally:
            entry["changes"] = self.diff(before, self.snapshot)

    def _transition(self, op):
        s, p, method = self.snapshot, op.parameters, op.method
        if method == "Folder.AddStandaloneHost_Task":
            s.get("new.ownership").update(owner="this", location="standalone", inventory_host_id=self.new_id)
        elif method == "HostSystem.EnterMaintenanceMode_Task":
            s.get("new.runtime")["maintenance"] = True
        elif method == "HostNetworkSystem.UpdateDnsConfig":
            s.get("new.base").update(deepcopy(p["base"]))
        elif method == "HostDateTimeSystem.UpdateDateTimeConfig":
            s.get("new.base")["ntp_servers"] = deepcopy(p["ntp_servers"])
        elif method == "HostServiceSystem.UpdateServicePolicy":
            s.get("new.base")["ntpd_policy"] = "on"
        elif method == "HostServiceSystem.StartService":
            s.get("new.base")["ntpd_running"] = True
        elif method == "LicenseAssignmentManager.UpdateAssignedLicense":
            s.get("new.ownership")["esxi_license_id"] = p["license_id"]
        elif op.step == 7:
            switches = s.get("new.network")["switches"]
            if "switch" in p:
                sw = deepcopy(p["switch"])
                old = next((x for x in switches if x.get("name") == sw["name"]), {})
                sw.setdefault("portgroups", deepcopy(old.get("portgroups", [])))
                switches[:] = [x for x in switches if x.get("name") != sw["name"]] + [sw]
            if "portgroup" in p:
                sw = next(x for x in switches if x["name"] == p["switch_name"])
                pg = deepcopy(p["portgroup"])
                sw["portgroups"] = [x for x in sw.get("portgroups", []) if x["name"] != pg["name"]] + [pg]
            for mapping in self.plan.get("network", {}).get("uplinks", []):
                nic = next((n for n in s.get("new.network")["pnics"] if n["device"] == mapping["selected_nic"]), None)
                if nic:
                    nic["switch"] = mapping["switch"]
        elif method == "HostNetworkSystem.AddVirtualNic":
            row = deepcopy(p["vmk"])
            row["roles"] = []
            row["device"] = "vmk" + str(len(s.get("new.network")["vmks"]))
            row["plan_key"] = p["key"]
            s.get("new.network")["vmks"].append(row)
        elif method == "HostVirtualNicManager.SelectVnicForNicType":
            row = next(v for v in s.get("new.network")["vmks"] if v.get("plan_key") == p["key"] or v.get("ip") == p["ip"])
            if p["role"] not in row["roles"]:
                row["roles"].append(p["role"])
        elif method == "ClusterComputeResource.MoveInto_Task":
            s.get("new.ownership").update(owner="this", location="target_cluster", cluster_id=self.plan["target"]["id"], inventory_host_id=self.new_id)
            if self.new_id not in s.get("cluster.host_ids"):
                s.get("cluster.host_ids").append(self.new_id)
            peers = [key for key in s.get("cluster.host_ids") if key != self.new_id]
            reference = s.get(f"host.{peers[0]}.vsan", {}) if peers else {}
            node = "synthetic-new-node"
            members = sorted({node, *(s.get(f"host.{key}.vsan", {}).get("status", {}).get("nodeUuid") for key in peers)} - {None})
            s.get("new.vsan").update(enabled=True, member=True, uuid=reference.get("uuid"), status={"nodeUuid": node, "memberUuid": members})
            for key in peers:
                s.get(f"host.{key}.vsan").setdefault("status", {})["memberUuid"] = list(members)
        elif method == "VsanVcClusterConfigSystem.VsanClusterReconfig":
            for domain in s.get("cluster.settings").get("fault_domains", []):
                domain["hosts"] = [h for h in domain.get("hosts", []) if h != self.new_id]
                if domain["name"] == p["fault_domain"]:
                    domain["hosts"].append(self.new_id)
            s.get("new.ownership")["fault_domain"] = p["fault_domain"]
        elif method == "VsanVcDiskManagementSystem.InitializeDiskMappings":
            disks = {d["id"]: d for d in s.get("new.disks")}
            group = p["group"]
            selected = [group["cache"], *group["capacity"]]
            if any(disks[d].get("eligible") is not True or any(disks[d].get(k) is not False for k in ("boot", "partitions", "vmfs", "claimed")) for d in selected):
                raise OperationError("SimulatedDiskIneligible: selected disk changed", "创建前重读发现磁盘资格变化")
            s.get("new.disk_groups").append({"cache": deepcopy(disks[group["cache"]]), "capacity": [deepcopy(disks[d]) for d in group["capacity"]]})
            for key in selected:
                disks[key].update(eligible=False, claimed=True)
            added = sum(disks[d]["size_bytes"] for d in group["capacity"])
            capacity = s.get("cluster.capacity")
            capacity["total_bytes"] += added
            capacity["free_bytes"] += added
            capacity["used_percent"] = capacity["used_bytes"] / capacity["total_bytes"] * 100
        elif method == "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary":
            self.health_retests += 1
            s.get("cluster.health")["generated_at"] = now()
            if self.fault == "health-red":
                s.get("cluster.health").update(overall="red")
                s.get("cluster.health")["tests"].append({"id": "newdiskfailure", "name": "模拟新主机磁盘健康失败", "status": "red"})
                if s.get("new.disk_groups"):
                    s.get("new.disk_groups")[0]["health"] = "red"
        elif method == "HostSystem.ExitMaintenanceMode_Task":
            s.get("new.runtime")["maintenance"] = False
        else:
            raise OperationError("SimulatedNotImplemented", "此模拟方法未实现")

    def _sync_inventory(self):
        if self.new_id in self.snapshot.get("cluster.host_ids", []):
            for key in ("identity", "runtime", "base", "network", "drivers", "disks", "disk_groups", "vsan"):
                if self.snapshot.known("new." + key):
                    self.snapshot.put("host." + self.new_id + "." + key, deepcopy(self.snapshot.get("new." + key)), "模拟内存读回")

    def perform_manual(self, action: str) -> None:
        if action == "management_migration":
            from ..planning import network_template
            template = network_template(self.snapshot, self.plan.get("template_host", ""))
            target = next((v for v in template["vmks"] if "management" in v.get("roles", [])), None)
            if target:
                source = self.snapshot.get(f"host.{template['host_id']}.network", {})
                switch = next((v for v in source.get("switches", []) if v.get("name") == target.get("switch")), None)
                if switch:
                    current = self.snapshot.get("new.network")["switches"]
                    current[:] = [v for v in current if v.get("name") != switch["name"]] + [deepcopy(switch)]
                for vmk in self.snapshot.get("new.network")["vmks"]:
                    if "management" in vmk.get("roles", []):
                        for key in ("switch", "switch_type", "portgroup", "vlan", "mtu"):
                            vmk[key] = target.get(key)
                for nic in self.snapshot.get("new.network")["pnics"]:
                    if nic.get("management"):
                        nic["switch"] = target.get("switch")
            self.snapshot.get("new.runtime")["connection_state"] = "connected"
        elif action == "reconnect":
            self.snapshot.get("new.runtime")["connection_state"] = "connected"
        else:
            raise ValueError("未知模拟人工动作")
        self.external_events.append({"at": now(), "action": action, "label": "模拟人工处理，仅修改内存"})

    @staticmethod
    def diff(before, after):
        return [{"source": k, "before": before.get(k), "after": after.get(k)} for k in sorted(set(before.reads) | set(after.reads)) if before.get(k) != after.get(k)]


def undo_value(current, before, after):
    """Undo only leaves this step changed; preserve unrelated external changes."""
    if before == after:
        return deepcopy(current)
    if isinstance(before, dict) and isinstance(after, dict) and isinstance(current, dict):
        result = deepcopy(current)
        for key in set(before) | set(after):
            if before.get(key) == after.get(key) and (key in before) == (key in after):
                continue
            if key not in before:
                if current.get(key) != after.get(key):
                    raise OperationError("UndoConflict", "本步写入字段又被人工修改，停止撤销")
                result.pop(key, None)
            elif key not in after:
                if key in current:
                    raise OperationError("UndoConflict", "本步删除字段又被人工添加，停止撤销")
                result[key] = deepcopy(before[key])
            else:
                result[key] = undo_value(current.get(key), before[key], after[key])
        return result
    if isinstance(before, list) and isinstance(after, list) and isinstance(current, list):
        candidates = ("id", "device", "name", "slot")
        key = next((k for k in candidates if all(isinstance(v, dict) and k in v for v in before + after + current)), None)
        if key:
            old, wrote = {v[key]: v for v in before}, {v[key]: v for v in after}
            result = {v[key]: deepcopy(v) for v in current}
            for ident in set(old) | set(wrote):
                if ident not in old:
                    if result.get(ident) != wrote[ident]:
                        raise OperationError("UndoConflict", "新增对象已被人工修改，停止撤销")
                    result.pop(ident, None)
                elif ident not in wrote:
                    if ident in result:
                        raise OperationError("UndoConflict", "对象已被人工重新创建，停止撤销")
                    result[ident] = deepcopy(old[ident])
                else:
                    result[ident] = undo_value(result.get(ident), old[ident], wrote[ident])
            return list(result.values())
    if current != after:
        raise OperationError("UndoConflict", "现状已偏离本步写入结果，停止撤销并保留现场")
    return deepcopy(before)
