"""Checkpointed workflow shared by explicit live and in-memory backends."""
from __future__ import annotations

from copy import deepcopy

from ..checks import cluster_checks, host_checks
from ..checks.rules import license_cost
from ..model import Finding, Snapshot, clean, digest, now, health_risk_items
from ..planning import future_steps, manual_steps, network_template, validate_plan, verify_planned_network
from ..planning.preparation import checklist, missing_required, address_table
from ..planning.planner import effective_switches, switch_values, portgroup_values
from .operations import MaintenanceExitNotReady, Operation, OperationError, WHITELIST, WriteOperations
from .simulation import SimulatedEnvironment, simulation_state, state_fingerprint
from .insurance import require_allowed
from .fingerprints import FINGERPRINT_VERSION, comparison_states, configuration_fingerprint, configuration_changes, matches_configuration, value_changes
from .progress_checks import membership_state, review_stage, step_done
from .network_review import NETWORK_CHANGE
from .maintenance import MAINTENANCE_MESSAGE, MAINTENANCE_REQUIRED, require_maintenance, requires_maintenance
from ..read_status import READ_FAILED, ReadFailure, auxiliary_read_failures, critical_read_failures, note_auxiliary_failures, require_read, unread_auxiliary
from .recovery import undo_started, forward_block_reason, restored_journal, undo_step_status, undo_progress

ACTIONS = {1: "核实开始前人工步骤", 2: "加入 vCenter，保持在数据中心下", 3: "进入维护模式", 4: "配置主机名和 DNS", 5: "配置 NTP 和服务", 6: "分配 ESXi 许可", 7: "配置或核对交换机及上联", 8: "配置或核对 vmk 与服务标记", 9: "人工迁移管理网络（按需）", 10: "最终检查", 11: "移入集群并设置故障域", 12: "创建磁盘组", 13: "健康复测与加入核实", 14: "单独退出维护模式", 15: "扩容后验收"}


class SimulationEngine:
    def __init__(self, snapshot: Snapshot, plan: dict, operator="工程师", confirmations=None, manual_states=None,
                 fault=None, event_callback=None, backend=None, allowed_vcenters=None):
        self.is_live = bool(backend is not None and getattr(backend, "is_live", False))
        self.allowed_vcenters = allowed_vcenters or []
        if self.is_live:
            if snapshot.origin.get("mode") != "live":
                raise PermissionError("存档或离线数据不能驱动真实写后端")
            require_allowed(snapshot, self.allowed_vcenters)
        elif backend is not None or snapshot.origin.get("mode") not in ("offline", "simulation", "archive"):
            raise PermissionError("真实连接必须显式选择真实后端并通过执行目标保险")
        self.plan = plan
        self.operator = operator
        self.confirmations = deepcopy(confirmations or {})
        self.manual_states = deepcopy(manual_states or {})
        self.environment = backend if self.is_live else SimulatedEnvironment(snapshot, plan, fault)
        self.writer: WriteOperations = self.environment
        self.initial = self.environment.read()
        self.status = "ready"
        self.phase = "execute"
        self.current_step = 1
        self.current_substep = ""
        self.steps = [{"number": i, "action": ACTIONS[i], "status": "未开始", "before": {}, "after": {}, "writes": [], "readback": None, "error": None} for i in range(1, 16)]
        self.final_findings: list[Finding] = []
        self.final_confirmations: dict = {}
        self.events: list[dict] = []
        self.callback = event_callback or (lambda event: None)
        self.error: dict | None = None
        self._approved_plan = ""
        self._expected_state = ""
        self._pause = False
        self._baselines: dict[int, Snapshot] = {}
        self._manual_done = False
        self._rollback_confirmed = False
        self.acceptance: dict | None = None
        self._boundary_snapshot = self.snapshot
        self.stop_after: int | None = None
        self.pause_reason = None
        self.paused_after = None
        self.undo_journal = {}
        self.preparation_checklist = []
        self.address_plan = []
        self._approved_plan_values = deepcopy(plan)
        self.reconfirmation = None
        if self.is_live:
            self.environment.event_callback = lambda event: self._event("后端进度", backend=event)

    def _state_fingerprint(self, snapshot):
        return configuration_fingerprint(snapshot, self._expected_node_uuid()) if self.is_live else state_fingerprint(snapshot)

    def _comparison_states(self, before, after):
        if self.is_live:
            return comparison_states(before, after, self._expected_node_uuid())
        unread = unread_auxiliary(before, after)
        return simulation_state(before, unread), simulation_state(after, unread)

    def _matches_state(self, snapshot, *, expected=None, baseline=None):
        expected = self._expected_state if expected is None else expected
        baseline = self._boundary_snapshot if baseline is None else baseline
        if self.is_live:
            return matches_configuration(snapshot, expected, baseline, self._expected_node_uuid())
        if self._state_fingerprint(snapshot) == expected:
            return True
        if self._state_fingerprint(baseline) != expected:
            return False
        before, after = self._comparison_states(baseline, snapshot)
        return before == after

    def _matches_review(self, snapshot, review):
        saved = review.get("state_snapshot")
        return self._matches_state(snapshot, expected=review.get("state_fingerprint", ""),
                                   baseline=Snapshot.from_dict(saved) if saved else None)

    def _expected_node_uuid(self):
        if step_done(self.steps, 11) and self.steps[10].get("after"):
            return Snapshot.from_dict(self.steps[10]["after"]).get("new.vsan", {}).get("status", {}).get("nodeUuid")
        return None

    def state_changes(self):
        current = self.snapshot
        if critical_read_failures(current) or (self.error or {}).get("raw") == READ_FAILED:
            return []
        changes = configuration_changes(self._boundary_snapshot, current, self._expected_node_uuid())
        if digest(self.plan) != self._approved_plan:
            changes += [{**row, "path": "方案." + row["path"]} for row in value_changes(self._approved_plan_values, self.plan)]
        return changes

    def _changed_error(self, explanation):
        return {"raw": "PlanOrStateChanged", "explanation": explanation, "changes": self.state_changes()}

    def _refresh(self, step):
        if self.is_live:
            require_allowed(self.snapshot, self.allowed_vcenters)
            current = self.environment.refresh_before_step(step)
            require_allowed(current, self.allowed_vcenters)
        else:
            current = self.snapshot
        require_read(current)

    @property
    def snapshot(self):
        return self.environment.read()

    @property
    def log(self):
        return self.environment.log

    def _event(self, action, **data):
        if self.is_live:
            action = action.replace("模拟", "")
        event = clean({"at": now(), "action": action, "step": self.current_step, "substep": self.current_substep, "operator": self.operator, **data})
        self.events.append(event)
        self.callback(event)

    def _pending(self, findings):
        return [f for f in findings if f.grade == "block" or f.grade == "confirm" and
                self.confirmations.get(f.code, {}).get("fingerprint") != f.fingerprint and self.final_confirmations.get(f.code, {}).get("fingerprint") != f.fingerprint]

    def _stop_read(self, exc, *, scope="step", row=None, maintenance_recheck=False):
        self.status = "failed"
        self.error = exc.to_error(scope=scope, maintenance_recheck=maintenance_recheck)
        self.final_findings = []
        self.reconfirmation = None
        if scope == "reconfirmation":
            self.final_confirmations.pop(NETWORK_CHANGE, None)
        if row is not None:
            row.update(status="未读到", error=self.error,
                       writes=[deepcopy(item) for item in self.log if item["step"] == row["number"]])
        self._event("读取未完成，停止执行", error=self.error)
        return self.report()

    def _preflight(self):
        self._refresh(1)
        s = self.snapshot
        checks = [*cluster_checks(s), *host_checks(s, network_template(s, self.plan.get("template_host", ""))), *validate_plan(s, self.plan)]
        checks = note_auxiliary_failures(s, checks)
        pending = self._pending(checks)
        tasks = manual_steps(s, self.plan, checks)
        self.preparation_checklist = checklist(s,self.plan,checks,self.manual_states,tasks)
        self.address_plan = address_table(s,self.plan)
        missing = missing_required(self.preparation_checklist)
        if pending or missing:
            self.status = "blocked"
            self.final_findings = pending
            self._event("开始执行条件未满足", pending=[f.to_dict() for f in pending], manuals=missing)
            return False
        self._approved_plan = digest(self.plan)
        self._approved_plan_values = deepcopy(self.plan)
        self._expected_state = self._state_fingerprint(s)
        self._boundary_snapshot = s
        self._event("确认点①", plan_fingerprint=self._approved_plan)
        return True

    def run(self):
        self.require_forward_execution()
        if self.status == "ready":
            try:
                if not self._preflight():
                    return self.report()
            except ReadFailure as exc:
                return self._stop_read(exc, scope="preflight")
            except (OperationError, PermissionError, OSError) as exc:
                self.status = "failed"
                self.error = {"raw": getattr(exc, "raw", str(exc)), "explanation": getattr(exc, "explanation", "执行前读取或目标保险失败")}
                self._event("执行前读取失败", error=self.error)
                return self.report()
        if self.status in ("completed", "rolled_back", "blocked", "waiting_exit", "failed", "waiting_manual", "waiting_confirmation"):
            return self.report()
        self.status = "running"
        while self.current_step <= 13:
            current = self.snapshot
            try:
                require_read(current)
            except ReadFailure as exc:
                return self._stop_read(exc)
            if digest(self.plan) != self._approved_plan or not self._matches_state(current):
                self.status = "waiting_confirmation"
                self.steps[self.current_step - 1]["status"] = "等待确认"
                self.error = self._changed_error("方案或现状已变化，必须重新核对并确认当前方案")
                self._event("方案或现状变化，停止执行", error=self.error)
                break
            if not self._step(self.current_step):
                break
            self.current_step += 1
            if self.current_step <= 13 and (self._pause or self.stop_after is not None and self.current_step - 1 >= self.stop_after):
                self.pause_reason = "requested_stop" if self.stop_after is not None and self.current_step - 1 >= self.stop_after else "operator_pause"
                self.paused_after = self.current_step - 1
                self._pause = False
                self.status = "paused"
                self._event("已在当前步骤完成后暂停")
                break
        if self.current_step == 14 and self.status == "running":
            self._pause = False
            if self.stop_after == 13:
                self.pause_reason, self.paused_after = "requested_stop", 13
            self.status = "waiting_exit"
            self._event("等待确认点②", message="建议业务低峰；退出后 DRS 可能迁入虚拟机，vSAN 可能再平衡")
        return self.report()

    def _step(self, number):
        row = self.steps[number - 1]
        row["status"] = "进行中"
        row.setdefault("started_at", now())
        self._baselines.setdefault(number, self.snapshot)
        row["before"] = self._baselines[number].to_dict()
        self.current_substep = "执行前读取"
        self._event("步骤开始")
        try:
            self._refresh(number)
            if self.is_live and number != 15 and not self._matches_state(self.snapshot):
                self.status = "waiting_confirmation"
                row["status"] = "等待确认"
                self.error = self._changed_error("步骤开始前的真实读回发现现状变化，须重新核对")
                self._event("真实现状变化", error=self.error)
                return False
            current = self.snapshot
            if number >= 2 and current.get("new.runtime", {}).get("connection_state") != "connected":
                raise OperationError("NewHostUnavailable", "执行前读回发现新主机连接异常，尚未发起本步写操作")
            if requires_maintenance(number, "execute"):
                require_maintenance(current.get("new.runtime", {}).get("maintenance"))
            if number <= 10 and current.get("new.ownership", {}).get("owner") == "other":
                raise OperationError("OwnershipChanged", "新主机已归其他 vCenter 管理，必须重新预检")
            if number == 9 and self._requires_manual() and not self._manual_done:
                self.status = "waiting_manual"
                row["status"] = "等待人工"
                self._boundary_snapshot = self.snapshot
                self._event("等待模拟人工迁移管理网络", message="完成后必须读回 vDS 管理 vmk 与连接状态")
                return False
            if number == 10:
                self.current_substep = "逐项读回与大包 ping"
                self._final_checks()
                pending = self._pending(self.final_findings)
                if pending:
                    self.status = "failed" if any(f.grade == "block" for f in pending) else "waiting_confirmation"
                    row["status"] = "失败" if self.status == "failed" else "等待确认"
                    row["readback"] = [f.to_dict() for f in self.final_findings]
                    self.error = {"raw": "FinalPrecheckBlocked" if self.status == "failed" else "NewConfirmationRequired", "explanation": "最终检查有阻断" if self.status == "failed" else "最终检查发现新的需确认项"}
                    self._expected_state = self._state_fingerprint(self.snapshot)
                    self._boundary_snapshot = self.snapshot
                    self._event("最终检查暂停", findings=row["readback"])
                    return False
            if number == 12:
                self.current_substep = "建组前重读磁盘资格"
                disks = {d["id"]: d for d in self.environment.read_disks_before_creation()}
                for op in self._commands(number):
                    if not self._satisfied(op):
                        group = op.parameters["group"]
                        if any(disks.get(d, {}).get("eligible") is not True or any(disks[d].get(k) is not False for k in ("boot", "partitions", "vmfs", "claimed")) for d in [group["cache"], *group["capacity"]]):
                            raise OperationError("DiskEligibilityChanged", "建组前重新读取磁盘资格与规划不一致，尚未调用建组")
            operations = self._commands(number)
            actual = 0
            for op in operations:
                self.current_substep = op.substep
                self._event("子步骤读取", method=op.method, target=op.target)
                if self._satisfied(op):
                    self._event("沿用／已完成，跳过写调用", method=op.method, target=op.target)
                    continue
                self.writer.apply(op)
                actual += 1
                if not self._satisfied(op):
                    raise OperationError("LiveReadbackMismatch" if self.is_live else "SimulatedReadbackMismatch", "写后读回与已确认方案不一致", op.method)
                if self.snapshot.get("new.runtime", {}).get("connection_state") != "connected":
                    raise OperationError("SimulatedDisconnected", "读回发现新主机失联", op.method)
                self._event("子步骤读回通过", method=op.method, target=op.target)
            if number in (7, 8) and self.plan.get("network", {}).get("mode") == "verify_only":
                from ..planning.planner import verify_network
                checks = verify_network(self.snapshot, self.plan)
                if any(f.grade == "block" for f in checks):
                    raise OperationError("ManualNetworkMismatch", "手工配置的网络与模板／方案不一致")
            if number == 13:
                from ..checks.rules import assess_health
                s = self.snapshot
                health = s.get("cluster.health", {})
                tests = health.get("tests", [])
                reds = [t for t in tests if t.get("status") == "red"]
                expected_reds = [t for t in reds if t.get("id") == "newhostmaintenance" and t.get("object") == self.environment.scope and t.get("expected_maintenance") is True and s.get("new.runtime", {}).get("maintenance") is True]
                unexpected_reds = [t for t in reds if t not in expected_reds]
                assessed = assess_health({**health, "tests": [t for t in tests if t not in expected_reds], "overall": "green" if reds and expected_reds and not unexpected_reds else health.get("overall")})
                health_ok = not assessed["blocked"] and not assessed["unknown"]
                groups_ok = all(g.get("health") in (None, "green", "healthy", "normal") for g in s.get("new.disk_groups", [])) and s.get("cluster.disks", {}).get("issues") == []
                self._event("健康复测摘要", summary={"conclusion": assessed["message"], "block": len(assessed.get("blocking_tests", [])) or int(assessed["blocked"]), "confirm": len(assessed["confirmation_tests"]), "groups_ok": groups_ok, "member": s.get("new.vsan", {}).get("member"), "partitioned": s.get("cluster.partition", {}).get("partitioned"), "risks": health_risk_items([t for t in tests if t not in expected_reds])})
                if not health_ok or not groups_ok or not s.get("new.vsan", {}).get("member") or s.get("cluster.partition", {}).get("partitioned") is not False or len(s.get("new.disk_groups", [])) != len(self.plan.get("disk_groups", [])):
                    raise OperationError("LivePostJoinHealthFailed" if self.is_live else "SimulatedPostJoinHealthFailed", "新成员、网络分区或磁盘组核实失败")
                initial_assessed = assess_health(self.initial.get("cluster.health", {}))
                risk_key = health_risk_items
                approved_initial = bool(self.confirmations.get("C-04")) and risk_key(initial_assessed["confirmation_tests"]) == risk_key(assessed["confirmation_tests"])
                checked_health = Snapshot.from_dict(s.to_dict())
                checked_health.put("cluster.health", {**health, "tests": [t for t in tests if t not in expected_reds]}, "本次复测，排除已核实的本主机维护预期项")
                current_health = next(f for f in cluster_checks(checked_health) if f.code == "C-04")
                approved_recheck = self.final_confirmations.get("C-04", {}).get("fingerprint") == current_health.fingerprint
                if assessed["confirm"] and not (approved_initial or approved_recheck):
                    finding = Finding("J-13-health", "加入后的健康需确认项", "confirm", assessed["message"], "逐项核实新发现的非阻断健康项", "确认后才允许退出维护模式", "核对当前复测结果并写明确认人", self.environment.scope,
                                      evidence={"health": {"status": "ok", "sources": ["第 13 步健康复测"], "value": risk_key(assessed["confirmation_tests"])}})
                    self.final_findings = [f for f in self.final_findings if f.code != finding.code] + [finding]
                    if self._pending([finding]):
                        self.status = "waiting_confirmation"
                        row["status"] = "等待确认"
                        self.error = {"raw": "NewConfirmationRequired", "explanation": "加入后健康出现新的需确认项"}
                        self._expected_state = self._state_fingerprint(self.snapshot)
                        self._boundary_snapshot = self.snapshot
                        return False
            previous_applied = any(x.get("changes") for x in self.log if x["step"] == number)
            row.update(status="完成" if actual or previous_applied or number in (1, 9, 10, 13, 15) else "跳过", completed_at=now(), after=self.snapshot.to_dict(),
                       writes=[deepcopy(x) for x in self.log if x["step"] == number], readback={"matched": True, "note": "已读回核实" if actual else "现状一致或本步仅核对，无写调用"}, error=None)
            if number == 9 and not self._requires_manual():
                row["status"] = "跳过"
                row["readback"]["note"] = "不需要迁移管理网络"
            if previous_applied and not actual:
                row["readback"]["note"] = "已根据现状确认前次任务实际完成，没有重复写调用"
            if number == 8:
                row["readback"]["device_notes"] = self.vmk_device_notes()
            if number == 15:
                current = self.snapshot
                self.acceptance = {"at": now(), "nodes": {"before": len(self.initial.get("cluster.host_ids", [])), "after": len(current.get("cluster.host_ids", []))},
                                   "raw_capacity_bytes": {"before": self.initial.get("cluster.capacity", {}).get("total_bytes"), "after": current.get("cluster.capacity", {}).get("total_bytes")},
                                   "health": current.get("cluster.health"), "objects": current.get("cluster.objects"), "resync": current.get("cluster.resync"),
                                   "partition": current.get("cluster.partition"), "policies": current.get("cluster.policies"), "new_host_maintenance": current.get("new.runtime", {}).get("maintenance")}
                row["readback"] = self.acceptance
            self.error = None
            self._expected_state = self._state_fingerprint(self.snapshot)
            self._boundary_snapshot = self.snapshot
            self._event("步骤完成", status=row["status"])
            return True
        except ReadFailure as exc:
            self._stop_read(exc, row=row)
            return False
        except (OperationError, ValueError, KeyError, PermissionError, OSError) as exc:
            self.status = "failed"
            task = getattr(exc, "task", "真实核查" if self.is_live else "模拟核查")
            if self.is_live and task == "模拟任务":
                task = "真实核查"
            self.error = {"raw": getattr(exc, "raw", str(exc)), "explanation": getattr(exc, "explanation", "执行状态或规划不完整" if self.is_live else "模拟状态或规划不完整"), "task": task}
            row.update(status="失败", completed_at=now(), error=self.error, writes=[deepcopy(x) for x in self.log if x["step"] == number], after=self.snapshot.to_dict())
            self._expected_state = self._state_fingerprint(self.snapshot)
            self._boundary_snapshot = self.snapshot
            self._event("失败后已重新读取", error=self.error, host_state=self._host_state(), changes=SimulatedEnvironment.diff(self.initial, self.snapshot))
            return False

    def _requires_manual(self):
        return any(m["id"] == "management_migration" for m in manual_steps(self.initial, self.plan, []))

    def _target(self, method, resource=None):
        kind = WHITELIST[method][0]
        obj = self.environment.scope
        if kind == "Folder":
            obj = str(self.plan["target"].get("datacenter_id")) + "/hostFolder"
        elif kind in ("ClusterComputeResource", "VsanVcClusterConfigSystem", "VsanVcClusterHealthSystem"):
            obj = self.plan["target"]["id"]
        elif kind == "DistributedVirtualSwitch":
            obj = resource
        return {"type": kind, "id": obj, "host": self.environment.scope}

    def _commands(self, step):
        s, p, result = self.snapshot, self.plan, []
        def add(method, params, substep, resource=None):
            result.append(Operation(step, method, self._target(method, resource), deepcopy(params), substep))
        if step == 2:
            add("Folder.AddStandaloneHost_Task", {}, "将新主机登记到数据中心")
        elif step == 3:
            add("HostSystem.EnterMaintenanceMode_Task", {}, "进入维护模式")
        elif step == 4:
            add("HostNetworkSystem.UpdateDnsConfig", {"base": {k: p.get("base", {}).get(k) for k in ("hostname", "domain", "dns_servers", "search_domains")}}, "主机名和 DNS")
        elif step == 5:
            current_ntp = self.initial.get("new.base", {})
            if current_ntp.get("ntp_servers") == p.get("base", {}).get("ntp_servers") and current_ntp.get("ntpd_running") is True and current_ntp.get("ntpd_policy") is not None:
                return result
            add("HostDateTimeSystem.UpdateDateTimeConfig", {"ntp_servers": p.get("base", {}).get("ntp_servers", [])}, "NTP 服务器")
            add("HostServiceSystem.UpdateServicePolicy", {"service": "ntpd", "policy": "on"}, "ntpd 随主机启动")
            add("HostServiceSystem.StartService", {"service": "ntpd"}, "启动 ntpd")
        elif step == 6:
            add("LicenseAssignmentManager.UpdateAssignedLicense", {"license_id": p.get("license_id")}, "分配选定 ESXi 许可")
        elif step == 7 and p.get("network", {}).get("mode") != "verify_only":
            for sw in effective_switches(p):
                sw = deepcopy(sw)
                sw["uplinks"] = [{"name": u.get("name"), "nic": u.get("selected_nic"), "role": u.get("role")} for u in p["network"].get("uplinks", []) if u.get("switch") == sw["name"]]
                if sw.get("type") == "vds":
                    add("DistributedVirtualSwitch.ReconfigureDvs_Task", {"switch": sw}, "加入 vDS 并映射上联", sw.get("id") or sw["name"])
                else:
                    skeleton = {**sw, "mtu": 1500, "uplinks": [], "teaming": {}, "portgroups": []}
                    add("HostNetworkSystem.AddVirtualSwitch", {"switch": skeleton, "existence_only": True}, "创建交换机 " + sw["name"])
                    groups = sw.pop("portgroups", [])
                    add("HostNetworkSystem.UpdateVirtualSwitch", {"switch": sw}, "交换机参数和上联 " + sw["name"])
                    for pg in groups:
                        add("HostNetworkSystem.AddPortGroup", {"switch_name": sw["name"], "portgroup": pg}, "端口组 " + pg["name"])
        elif step == 8 and p.get("network", {}).get("mode") != "verify_only":
            import re
            def device_order(item):
                match = re.fullmatch(r"vmk(\d+)", str(item[1].get("device", "")))
                return (int(match.group(1)) if match else 10000, item[0])
            for key, row in sorted(p.get("network", {}).get("vmks", {}).items(), key=device_order):
                add("HostNetworkSystem.AddVirtualNic", {"key": key, "vmk": row}, "创建 vmk " + key)
                for role in row.get("roles") or [key]:
                    add("HostVirtualNicManager.SelectVnicForNicType", {"key": key, "ip": row.get("ip"), "role": role}, f"vmk {key} 服务标记 {role}")
        elif step == 11:
            add("ClusterComputeResource.MoveInto_Task", {}, "移入目标集群，保持维护模式")
            if p.get("fault_domain"):
                add("VsanVcClusterConfigSystem.VsanClusterReconfig", {"fault_domain": p["fault_domain"]}, "设置新主机故障域")
        elif step == 12:
            for i, group in enumerate(p.get("disk_groups", []), 1):
                add("VsanVcDiskManagementSystem.InitializeDiskMappings", {"group": group}, f"创建磁盘组 {i}")
        elif step == 13:
            add("VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary", {"fetchFromCache": False}, "健康实时重测" if self.is_live else "单次模拟健康重测")
        elif step == 14:
            add("HostSystem.ExitMaintenanceMode_Task", {}, "退出维护模式")
        return result

    def _satisfied(self, op):
        s, p, m = self.snapshot, op.parameters, op.method
        if op.step == 2:
            ownership = s.get("new.ownership", {})
            return ownership.get("owner") == "this" and ownership.get("location") in ("standalone", "empty_cluster")
        if op.step == 3:
            return s.get("new.runtime", {}).get("maintenance") is True
        if op.step == 4:
            return all(s.get("new.base", {}).get(k) == v for k, v in p["base"].items())
        if op.step == 5:
            base = s.get("new.base", {})
            return base.get("ntp_servers") == p["ntp_servers"] if "ntp_servers" in p else base.get("ntpd_policy") == "on" if "policy" in p else base.get("ntpd_running") is True
        if op.step == 6:
            return s.get("new.ownership", {}).get("esxi_license_id") == p["license_id"]
        if op.step == 7:
            if "switch" in p:
                desired = p["switch"]
                current = next((v for v in s.get("new.network")["switches"] if v["name"] == desired["name"]), None)
                return current is not None if p.get("existence_only") else bool(current and switch_values(current) == switch_values(desired))
            current = next((v for v in s.get("new.network")["switches"] if v["name"] == p["switch_name"]), {})
            return any(portgroup_values(pg, current) == portgroup_values(p["portgroup"], current) for pg in current.get("portgroups", []))
        if op.step == 8:
            rows = s.get("new.network", {}).get("vmks", [])
            if "vmk" in p:
                desired = p["vmk"]
                return any(all(v.get(k) == desired.get(k) for k in ("ip", "mask", "gateway", "mtu", "tcpip_stack", "portgroup", "switch")) for v in rows)
            return any(v.get("ip") == p["ip"] and p["role"] in v.get("roles", []) for v in rows)
        if op.step == 11:
            own = s.get("new.ownership", {})
            return any(d.get("name") == p["fault_domain"] and own.get("inventory_host_id") in d.get("hosts", []) for d in s.get("cluster.settings", {}).get("fault_domains", [])) if "fault_domain" in p else own.get("location") == "target_cluster" and own.get("cluster_id") == self.plan["target"]["id"] and s.get("new.runtime", {}).get("maintenance") is True and membership_state(s, self.initial)["ready"]
        if op.step == 12:
            desired = p["group"]
            return any(g.get("cache", {}).get("id") == desired["cache"] and [d["id"] for d in g.get("capacity", [])] == desired["capacity"] for g in s.get("new.disk_groups", []))
        if op.step == 13:
            return self.environment.health_retests == 1 and (not self.is_live or getattr(self.environment, "health_retest_verified", False))
        if op.step == 14:
            return s.get("new.runtime", {}).get("maintenance") is False
        return False

    def _final_checks(self):
        self.environment.enter_final_checks()
        s = self.snapshot
        require_read(s)
        findings = list(cluster_checks(s))
        def check(code, title, matched, current, sources=()):
            findings.append(Finding(code, title, "pass" if matched else "block", current, "读回值与已确认方案一致", "未核实前不能加入目标集群", "核对规划和真实读回后重新检查" if self.is_live else "核对规划和模拟状态后重新检查", self.environment.scope,
                                    evidence=s.evidence(list(sources)) if sources else {"live_readback" if self.is_live else "simulation": {"status": "ok", "sources": ["真实定点／最终全量读取" if self.is_live else "模拟内存读回"], "value": current}}))
        identity_same = all(s.get(key, {}).get(field) == self.initial.get(key, {}).get(field) and s.get(key, {}).get(field) for key, field in (("vc.about", "instance_uuid"), ("cluster.identity", "id"), ("new.identity", "uuid")))
        check("F-identity", "执行目标身份", identity_same, "vCenter UUID、目标集群及新主机硬件 UUID 与已确认基线一致")
        check("F-cluster-members", "现有节点集合", set(s.get("cluster.host_ids", [])) == set(self.initial.get("cluster.host_ids", [])), "现有节点应与方案基线一致；变化后需重新规划网络探测与扩容")
        base = s.get("new.base", {})
        for key, desired in self.plan.get("base", {}).items():
            if key not in ("ntpd_running", "ntpd_policy"):
                check("F-base/" + key, "基础配置 " + key, base.get(key) == desired, f"{base.get(key)}；规划 {desired}")
        ntp_original = self.initial.get("new.base", {})
        ntp_kept = ntp_original.get("ntp_servers") == self.plan.get("base", {}).get("ntp_servers") and ntp_original.get("ntpd_running") is True and ntp_original.get("ntpd_policy") is not None
        expected_policy = ntp_original.get("ntpd_policy") if ntp_kept else "on"
        check("F-ntp", "NTP 服务", base.get("ntpd_running") is True and base.get("ntpd_policy") == expected_policy, f"ntpd 应运行；启动策略 {base.get('ntpd_policy')}，要求 {expected_policy}（已运行且服务器一致时保留现有策略）")
        check("F-license", "许可分配", s.get("new.ownership", {}).get("esxi_license_id") == self.plan.get("license_id"), "当前分配与方案许可标识比对")
        if self.plan.get("network", {}).get("mode") == "verify_only":
            from ..planning import verify_network
            findings.extend(verify_network(s, self.plan))
        else:
            findings.extend(verify_planned_network(s, self.plan))
        for key, row in self.plan.get("network", {}).get("vmks", {}).items():
            for peer in self.initial.get("cluster.host_ids", []):
                peer_rows = self.initial.get(f"host.{peer}.network", {}).get("vmks", [])
                roles = set(row.get("roles") or [key])
                target = next((v for v in peer_rows if roles & set(v.get("roles", []))), {})
                matched = bool(target.get("ip")) and not (getattr(self.environment, "fault", "") == "mtu" and key == next(iter(self.plan["network"]["vmks"])) and peer == self.initial.get("cluster.host_ids")[0])
                detail = {"source_vmk": key, "source_ip": row.get("ip"), "target_host": peer, "target_ip": target.get("ip"), "count": 3, "dont_fragment": True, "payload_bytes": int(row.get("mtu", 1500)) - 28, "large_ping": matched, "small_ping": True, "simulation": not self.is_live}
                if self.is_live:
                    source = next((v for v in s.get("new.network", {}).get("vmks", []) if v.get("ip") == row.get("ip")), {})
                    detail = next((p for p in s.get("execution.pings", []) if p.get("plan_key") == key and p.get("target_ip") == target.get("ip") and p.get("source_vmk") == source.get("device")), {**detail, "large_ping": None, "small_ping": None, "error": "未取得真实 ping 结果"})
                    matched = detail.get("large_ping") is True and detail.get("packets") == 3 and detail.get("payload") == int(row.get("mtu", 1500)) - 28
                verdict = lambda value: "通过" if value is True else "不通" if value is False else "未核实／未执行"
                peer_name = self.initial.get(f"host.{peer}.identity", {}).get("name") or target.get("ip")
                received = detail.get("large_received", 3 if matched else "未核实")
                ping_result = "大包通过（小包无需补测）" if detail.get("large_ping") is True else f"大包{verdict(detail.get('large_ping'))}；小包{verdict(detail.get('small_ping'))}"
                summary = f"源 {detail.get('source_vmk') or key}（{row.get('ip')}）→ {peer_name}（{target.get('ip')}）；DF 不分片，负载 {int(row.get('mtu', 1500)) - 28} 字节，发送 3 个包，收到 {received}/3 包；{ping_result}"
                if detail.get("errors"):
                    summary += "；" + "；".join(detail["errors"])
                check(f"F-ping/{key}/{peer}", "大包 ping" + ("（模拟）" if not self.is_live else ""), matched, summary)
        from ..checks.rules import dt
        nt, vt = dt(s.get("new.time")), dt(s.get("vc.time"))
        check("F-time", "与 vCenter 时间差", bool(nt and vt and abs((nt - vt).total_seconds()) <= 60), "要求时间差不超过 60 秒",
              ("new.time", "vc.time"))
        selected = {x for g in self.plan.get("disk_groups", []) for x in [g["cache"], *g["capacity"]]}
        disks = {d["id"]: d for d in s.get("new.disks", [])}
        check("F-disks", "最终磁盘资格", bool(selected) and all(disks.get(d, {}).get("eligible") is True and all(disks[d].get(k) is False for k in ("boot", "partitions", "vmfs", "claimed")) for d in selected), "按设备标识重新读取资格及占用")
        self.final_findings = note_auxiliary_failures(s, findings)
        self._event("最终检查摘要", pings=[f.current for f in findings if f.code.startswith("F-ping/")],
                    findings=[f.to_dict() for f in self.final_findings], pending=[f.to_dict() for f in self._pending(self.final_findings)])

    def pause_after_current(self):
        self._pause = True

    def resume(self, *, full_read=False):
        self.require_forward_execution()
        if self.status != "paused":
            return self.report()
        if full_read and self._review_resume_auxiliary(self.snapshot):
            return self.report()
        self.status = "running"
        self.pause_reason, self.paused_after = None, None
        return self.run()

    def _review_resume_auxiliary(self, snapshot):
        """A fresh full read on resume may need item approval without plan drift."""
        missing = {key for key in auxiliary_read_failures(snapshot)
                   if self._boundary_snapshot.known(key) or key not in self._boundary_snapshot.reads}
        if not missing or digest(self.plan) != self._approved_plan or not self._matches_state(snapshot):
            return False
        findings, _ = review_stage(snapshot, self.initial, self._boundary_snapshot, self.plan, self.steps)
        affected = [finding for finding in findings if missing.intersection(finding.evidence)]
        pending = self._pending(affected)
        if not pending:
            return False
        self.final_findings = affected
        if any(f.grade == "block" for f in pending):
            self.status = "blocked"
            self.error = {"raw": "StageRecheckBlocked", "explanation": "辅助读取未能核实，原检查仍要求阻断。",
                          "blockers": [f.to_dict() for f in pending if f.grade == "block"]}
        else:
            self.status = "waiting_confirmation"
            self._set_reconfirmation(snapshot, None, approved=True)
        return True

    def prepare_reconfirmation(self):
        """Load current evidence before a user can confirm any changes."""
        self.require_forward_execution()
        error = self.error or {}
        failed_read = error.get("raw") == READ_FAILED and error.get("scope") == "reconfirmation"
        changed = self.status in ("waiting_confirmation", "blocked") and error.get("raw") in ("PlanOrStateChanged", "StageRecheckBlocked")
        if self.phase != "execute" or not (changed or failed_read):
            raise ValueError("当前没有等待重新确认的方案／现状变化")
        self.current_substep = "重新核查方案与现场"
        try:
            self._refresh_reconfirmation()
        except ReadFailure as exc:
            return self._stop_read(exc, scope="reconfirmation")
        s = self.snapshot
        identity_pairs = [(s.get("vc.about", {}).get("instance_uuid"), self.initial.get("vc.about", {}).get("instance_uuid")),
                          (s.get("cluster.identity", {}).get("id"), self.initial.get("cluster.identity", {}).get("id")),
                          (s.get("new.identity", {}).get("uuid"), self.initial.get("new.identity", {}).get("uuid"))]
        if any(not a or not b or a != b for a, b in identity_pairs) or self.plan.get("target", {}).get("id") != self.initial.get("cluster.identity", {}).get("id") or self.plan.get("new_host") != self.initial.origin.get("new_host"):
            raise ValueError("目标身份变化，必须新建方案")
        self.reconfirmation = None
        findings, proposal = review_stage(s, self.initial, self._boundary_snapshot, self.plan, self.steps)
        self._carry_license_confirmation(findings)
        if any(f.grade == "block" for f in findings):
            return self._block_reconfirmation(findings)
        self.final_findings = findings
        self.status = "waiting_confirmation"
        same_plan = digest(self.plan) == self._approved_plan and self._matches_state(s)
        self._set_reconfirmation(s, proposal, approved=bool(auxiliary_read_failures(s) and same_plan))
        return self.report()

    def _block_reconfirmation(self, findings):
        blockers = [f.to_dict() for f in findings if f.grade == "block"]
        self.final_findings = findings
        self.reconfirmation = None
        self.status = "blocked"
        self.error = {"raw": "StageRecheckBlocked", "explanation": "重新核查仍有阻断；按下列检查项处理后，用 --continue 再次重新核查",
                      "blockers": blockers}
        self._event("重新核查仍有阻断", findings=blockers)
        return self.report()

    def _set_reconfirmation(self, snapshot, proposal, *, approved):
        self.reconfirmation = {"plan_fingerprint": digest(self.plan), "state_fingerprint": self._state_fingerprint(snapshot),
                               "state_snapshot": snapshot.to_dict(), "proposal": proposal, "approved": approved}
        self.error = {"raw": "ReconfirmationRequired",
                      "explanation": "辅助读取未完成，请按检查结果逐项核对。" if approved else "重新核查完成，请核对当前方案及变化。"}

    def _refresh_reconfirmation(self):
        if self.is_live:
            require_allowed(self.snapshot, self.allowed_vcenters)
            current = self.environment.refresh_reconfirmation(self.current_step)
            require_allowed(current, self.allowed_vcenters)
        else:
            current = self.snapshot
        require_read(current)

    def reconfirm(self, operator=None, *, prepared=False):
        self.require_forward_execution()
        if not prepared:
            self.prepare_reconfirmation()
        if not self.reconfirmation or self.status != "waiting_confirmation":
            return self.report()
        if operator:
            self.operator = operator
        self.reconfirmation["approved"] = True
        if self._pending(self.final_findings):
            self.error = {"raw": "ReconfirmationRequired", "explanation": "重新核查存在需确认项，请逐项确认"}
            return self.report()
        return self._finish_reconfirmation()

    def _continue_reconfirmed(self, snapshot, network_change=None):
        self._approved_plan = digest(self.plan)
        self._approved_plan_values = deepcopy(self.plan)
        self.environment.plan = deepcopy(self.plan)
        self._expected_state = self._state_fingerprint(snapshot)
        self._boundary_snapshot = snapshot
        self.reconfirmation = None
        self.pause_reason, self.paused_after = None, None
        self.status = "running"
        self.error = None
        if network_change is not None:
            self._event("已确认统一网络调整", changes=network_change.evidence["network.changes"]["value"],
                        approval=self.final_confirmations[NETWORK_CHANGE])
        self._event("已重新确认方案及当前状态", plan_fingerprint=self._approved_plan)
        return self.run()

    def _finish_reconfirmation(self):
        review = self.reconfirmation or {}
        if not review.get("approved", True):
            return self.report()
        proposal = review.get("proposal")
        try:
            if proposal is not None and self.is_live:
                # The first read may predate several human prompts.
                self._refresh_reconfirmation()
            else:
                require_read(self.snapshot)
        except ReadFailure as exc:
            return self._stop_read(exc, scope="reconfirmation")
        snapshot = self.snapshot
        changed = (review.get("plan_fingerprint") != digest(self.plan)
                   or not self._matches_review(snapshot, review))
        saved = review.get("state_snapshot")
        reviewed_snapshot = Snapshot.from_dict(saved) if saved else self._boundary_snapshot
        unread = unread_auxiliary(reviewed_snapshot, snapshot)
        availability_changed = any(reviewed_snapshot.known(key) != snapshot.known(key) for key in unread)
        if not changed and (proposal is not None or availability_changed):
            findings, current_proposal = review_stage(snapshot, self.initial, self._boundary_snapshot, self.plan, self.steps)
            self._carry_license_confirmation(findings)
            pending = self._pending(findings)
            if current_proposal == proposal and pending and all(unread.intersection(f.evidence) for f in pending):
                if any(f.grade == "block" for f in pending):
                    return self._block_reconfirmation(findings)
                self.final_findings = findings
                self._set_reconfirmation(snapshot, proposal, approved=True)
                return self.report()
            changed = current_proposal != proposal or bool(pending)
        if changed:
            self.reconfirmation = None
            self.final_confirmations.pop(NETWORK_CHANGE, None)
            self.error = self._changed_error("确认期间方案或现状再次变化，请重新核对。")
            self._event("确认前现状变化", error=self.error)
            return self.report()
        finding = None
        if proposal is not None:
            finding = next(f for f in self.final_findings if f.code == NETWORK_CHANGE)
            self.plan = deepcopy(proposal)
        return self._continue_reconfirmed(snapshot, finding)

    def _carry_license_confirmation(self, findings):
        """Keep an existing approval only for the same entitlement/risk."""
        if not step_done(self.steps, 11):
            return
        old = next(f for f in cluster_checks(self.initial) if f.code == "C-13")
        new = next(f for f in findings if f.code == "C-13")
        approval = self.confirmations.get(old.code, {})
        before, after = (s.get("cluster.vsan_license", {}) for s in (self.initial, self.snapshot))
        cost = license_cost(before, self.initial.get("new.identity", {}))
        stable = lambda row: {k: v for k, v in row.items() if k not in ("used", "remaining")}
        counters_ok = before.get("used") == after.get("used") or isinstance(cost, int) and isinstance(before.get("used"), (int, float)) and isinstance(after.get("used"), (int, float)) and before["used"] <= after["used"] <= before["used"] + cost
        hardware = lambda s: {k: v for k, v in s.get("new.identity", {}).items() if k not in ("name", "address")}
        if approval.get("fingerprint") == old.fingerprint and old.grade == new.grade == "confirm" and old.unavailable == new.unavailable and stable(before) == stable(after) and counters_ok and hardware(self.initial) == hardware(self.snapshot):
            self.final_confirmations[old.code] = {**approval, "fingerprint": new.fingerprint, "inherited_from": old.fingerprint, "reason": "同一许可及原风险，本次入集群的预期归属变化不重复确认"}

    def retry(self):
        self.require_forward_execution()
        if self.status != "failed":
            return self.report()
        if (self.error or {}).get("raw") in (READ_FAILED, MAINTENANCE_REQUIRED):
            return self.manual_continue()
        self._event("重试前读回，已完成部分将沿用")
        if self.is_live:
            require_allowed(self.snapshot, self.allowed_vcenters)
            self.environment.reconnect()
        self.status = "running"
        return self.run()

    def manual_continue(self):
        self.require_forward_execution()
        error = self.error or {}
        if error.get("raw") == READ_FAILED and error.get("scope") == "reconfirmation":
            return self.prepare_reconfirmation()
        if error.get("raw") == READ_FAILED and self.current_step == 1 and not self._approved_plan:
            self.status = "ready"
            return self.run()
        maintenance_recheck = error.get("raw") == MAINTENANCE_REQUIRED or error.get("maintenance_recheck", False)
        try:
            self._refresh(self.current_step)
        except ReadFailure as exc:
            return self._stop_read(exc, maintenance_recheck=maintenance_recheck)
        except (OperationError, PermissionError, OSError) as exc:
            self.status = "failed"
            self.error = {"raw": getattr(exc, "raw", str(exc)), "explanation": getattr(exc, "explanation", "人工处理后未能读回核实")}
            self._event("人工处理后读取失败", error=self.error)
            return self.report()
        current = self.snapshot
        if requires_maintenance(self.current_step, "execute") and current.get("new.runtime", {}).get("maintenance") is not True:
            self.status = "blocked"
            self.error = {"raw": MAINTENANCE_REQUIRED, "explanation": MAINTENANCE_MESSAGE}
            self._event("维护模式未恢复，阻断继续", error=self.error)
            return self.report()
        before_values, after_values = self._comparison_states(self._boundary_snapshot, current)
        changes = [key for key in before_values.keys() | after_values.keys() if before_values.get(key) != after_values.get(key)]
        if self.status == "waiting_manual":
            management = [v for v in self.snapshot.get("new.network", {}).get("vmks", []) if "management" in v.get("roles", [])]
            if not management or any(v.get("switch_type") != "vds" for v in management) or self.snapshot.get("new.runtime", {}).get("connection_state") != "connected":
                self.error = {"raw": "ManualVerificationFailed", "explanation": "管理 vmk 尚未在 vDS 或主机未连接，仍等待人工"}
                self._event("人工步骤读回未通过", error=self.error)
                return self.report()
            if any(key not in ("new.network", "new.runtime", "new.connection") for key in changes) or any(f.grade == "block" for f in verify_planned_network(current, self.plan)):
                self.status = "waiting_confirmation"
                self.error = self._changed_error("人工处理之外的现状变化，需重新确认")
                return self.report()
            self._manual_done = True
        elif self.status not in ("failed", "paused") and not maintenance_recheck:
            return self.report()
        elif changes:
            # An explicitly requested reconnect may restore only connectionState;
            # all other changed evidence requires a fresh approval.
            old_runtime = deepcopy(self._boundary_snapshot.get("new.runtime", {}))
            old_runtime["connection_state"] = "connected"
            if maintenance_recheck:
                old_runtime["maintenance"] = True
            repaired = all(key == "new.runtime" for key in changes) and current.get("new.runtime") == old_runtime
            if not repaired:
                self.status = "waiting_confirmation"
                self.error = self._changed_error("人工处理改变了其他现状，需重新确认")
                return self.report()
        self._expected_state = self._state_fingerprint(self.snapshot)
        self._boundary_snapshot = self.snapshot
        self.error = None
        self.status = "running"
        self._event("人工处理后已重新读取，继续")
        return self.run()

    def confirm_final(self, code, checked=True, note="", operator=None):
        self.require_forward_execution()
        if self.reconfirmation and not self.reconfirmation.get("approved", True):
            raise PermissionError("请先核对并确认重新读取的方案。")
        if self.error and self.error.get("raw") == "PlanOrStateChanged":
            raise PermissionError("方案或现状已变化，必须先重新核对，不能确认旧检查项绕过")
        finding = next((f for f in self.final_findings if f.code == code and f.grade == "confirm"), None)
        if not finding:
            raise ValueError("只能确认当前最终检查需确认项")
        if checked:
            self.final_confirmations[code] = {"fingerprint": finding.fingerprint, "operator": operator or self.operator, "at": now(), "note": note}
        else:
            self.final_confirmations.pop(code, None)
        self._event("最终检查确认", code=code, checked=checked, note=note)
        if self.status == "waiting_confirmation" and not self._pending(self.final_findings):
            if self.error and self.error.get("raw") == "ReconfirmationRequired":
                return self._finish_reconfirmation()
            self._expected_state = self._state_fingerprint(self.snapshot)
            self._boundary_snapshot = self.snapshot
            self.status = "running"
            return self.run()
        return self.report()

    def recheck_final(self):
        """Refresh evidence before a human confirms a stopped final check."""
        self.require_forward_execution()
        if self.status != "waiting_confirmation":
            return self.report()
        if (self.error or {}).get("raw") == "ReconfirmationRequired":
            reviewed = self.reconfirmation or {}
            if (reviewed.get("plan_fingerprint") != digest(self.plan)
                    or not self._matches_review(self.snapshot, reviewed)):
                self.reconfirmation = None
                self.final_confirmations.pop(NETWORK_CHANGE, None)
                self.error = self._changed_error("确认期间方案或现状再次变化，请重新核对。")
                self._event("确认前现状变化", error=self.error)
            elif reviewed.get("approved", True) and not self._pending(self.final_findings):
                return self._finish_reconfirmation()
            return self.report()
        if self.is_live:
            try:
                self._refresh(self.current_step)
            except ReadFailure as exc:
                return self._stop_read(exc)
            if not self._matches_state(self.snapshot) or digest(self.plan) != self._approved_plan:
                self.error = self._changed_error("确认前读回发现其他配置或风险已变化，须先重新核对整个方案")
                self._event("确认前现状变化", error=self.error)
                return self.report()
        if self.current_step == 10:
            try:
                self._final_checks()
            except ReadFailure as exc:
                return self._stop_read(exc)
            if self.is_live and not self._matches_state(self.snapshot):
                self.error = self._changed_error("最终检查重读发现现状变化，不能沿用旧确认项")
                return self.report()
            if any(f.grade == "block" for f in self.final_findings):
                self.status = "failed"
                self.error = {"raw": "FinalPrecheckBlocked", "explanation": "重新检查仍有阻断"}
            elif not self._pending(self.final_findings):
                self._expected_state = self._state_fingerprint(self.snapshot)
                self._boundary_snapshot = self.snapshot
                self.status = "running"
                return self.run()
        elif self.current_step == 13:
            if self.is_live and not getattr(self.environment, "health_retest_verified", False):
                raise PermissionError("健康复测结果尚未核实，不能重复发起复测或假定通过")
            self.status = "running"
            if self._step(13):
                self.current_step = 14
                self.status = "waiting_exit"
        self._event("等待确认前已重新核查")
        return self.report()

    def exit_maintenance(self, confirm=True):
        self.require_forward_execution()
        if self.status != "waiting_exit" or not confirm:
            raise MaintenanceExitNotReady()
        if self.is_live:
            require_allowed(self.snapshot, self.allowed_vcenters)
        if digest(self.plan) != self._approved_plan or not self._matches_state(self.snapshot):
            self.status = "waiting_confirmation"
            self.error = self._changed_error("退出维护模式前现状或方案变化，请重新核对")
            return self.report()
        self.current_step = 14
        self.status = "running"
        self._event("确认点②", message="用户已确认低峰执行及 DRS／再平衡影响")
        if self._step(14):
            self.current_step = 15
            if self._step(15):
                self.status = "completed"
                self._event("模拟扩容完成", acceptance=self.acceptance)
        return self.report()

    def _host_state(self):
        s = self.snapshot
        return {"in_vcenter": s.get("new.ownership", {}).get("owner") == "this", "maintenance": s.get("new.runtime", {}).get("maintenance"), "in_cluster": s.get("new.ownership", {}).get("location") == "target_cluster", "connection": s.get("new.runtime", {}).get("connection_state")}

    def undo_started(self):
        return undo_started({"phase":self.phase, "undo_journal":self.undo_journal, "status":self.status})

    def require_forward_execution(self):
        if self.undo_started():
            raise PermissionError(forward_block_reason())

    def undo_progress(self, rows=None):
        return undo_progress({"phase":self.phase, "undo_journal":self.undo_journal, "status":self.status, "current_step":self.current_step}, self.rollback_plan() if rows is None else rows)

    def rollback_plan(self):
        unsafe = self._host_state()["in_cluster"] or any(r["number"] >= 11 and r["writes"] for r in self.steps)
        result = []
        for number in sorted(self._baselines, reverse=True):
            row = self.steps[number - 1]
            if any(log.get("changes") for log in self.log if log["step"] == number):
                status = undo_step_status(self.undo_journal, number)
                done = status == "已撤销"
                action, risk = self._undo_description(number, row)
                result.append({"step": number, "action": action, "object": self.plan.get("new_host"), "before": row.get("after"), "after": self._baselines[number].to_dict(),
                               "undo_status": status, "executable": not unsafe and not done, "risk": "主机已进入 vSAN 集群，先评估对象、容量和安全移出；本批不提供一键撤销" if unsafe else risk})
        if self.is_live and any(r["step"] == 2 for r in result):
            # User approved on 2026-11-13: retain maintenance for removing a
            # newly registered compute resource, then restore via direct ESXi.
            maintenance = [r for r in result if r["step"] == 3]
            result = [r for r in result if r["step"] != 3] + maintenance
        return result

    def _undo_description(self, number, row):
        prefix = "撤销" if self.is_live else "模拟撤销"
        address = self.plan.get("new_host", "新主机")
        before = self._baselines[number]
        after = Snapshot.from_dict(row["after"]) if row.get("after") else self.snapshot
        if number == 8:
            old = {v.get("device") for v in before.get("new.network", {}).get("vmks", [])}
            names = [f"{v.get('device')}（{v.get('ip')}，{' + '.join({'vmotion':'vMotion','vsan':'vSAN'}.get(r,r) for r in v.get('roles', []))}）" for v in after.get("new.network", {}).get("vmks", []) if v.get("device") not in old]
            return f"{prefix}第 8 步：删除 {address} 上本次创建的 {'、'.join(names)}", "删除后该主机相应的 vSAN/vMotion 网络不可用"
        if number == 7:
            old = {v.get("name") for v in before.get("new.network", {}).get("switches", [])}
            switches = [v for v in after.get("new.network", {}).get("switches", []) if v.get("name") not in old]
            names = "、".join(v.get("name", "交换机") for v in switches)
            nics = "、".join(u.get("nic", "") for v in switches for u in v.get("uplinks", []))
            return f"{prefix}第 7 步：将 {address} 从 {names or '本次配置的网络'} 移除／恢复（释放 {nics or '本次上联'}）", "新主机相应网络将不可用；管理网络保持不变"
        if number == 3:
            return f"{prefix}第 3 步：{address} 退出维护模式", "退出后主机可承接业务，请核对当前状态"
        if number == 2:
            return f"{prefix}第 2 步：从 vCenter 移除本次登记的 {address}", "仅本次登记、无虚拟机且维护中的独立主机"
        return f"{prefix}第 {number} 步：恢复 {address} 的 {row['action']}", "按执行前值恢复；现状不一致就停止"

    def vmk_device_notes(self):
        result = []
        for key, planned in self.plan.get("network", {}).get("vmks", {}).items():
            actual = next((v for v in self.snapshot.get("new.network", {}).get("vmks", []) if v.get("ip") == planned.get("ip")), None)
            if actual and planned.get("device") and actual.get("device") != planned["device"]:
                result.append(f"实际 {actual.get('device')}（现有节点为 {planned['device']}）：{planned.get('ip')}，后续打标记及撤销按实际编号")
        return result

    def rollback(self, confirm=True):
        if self.is_live:
            require_allowed(self.snapshot, self.allowed_vcenters)
        if self.status == "running":
            raise ValueError("请在当前步骤结束后暂停，再生成撤销清单")
        all_rows = self.rollback_plan()
        rows = [r for r in all_rows if r.get("undo_status") != "已撤销"]
        if not confirm or not all_rows or any(not row["executable"] for row in rows):
            raise PermissionError("未确认撤销或已入集群，不能执行撤销")
        self.phase = "undo"
        self.pause_reason, self.paused_after = None, None
        for row in rows:
            self.current_step = row["step"]
            self.current_substep = row["action"]
            self.undo_journal[str(row["step"])] = {"status": "running", "started_at": now(), "action": row["action"]}
            self._event("撤销步骤开始")
            after = self.steps[row["step"] - 1].get("after") or self.snapshot.to_dict()
            try:
                result = self.writer.undo_step(Snapshot.from_dict(deepcopy(row["after"])), Snapshot.from_dict(after), row["step"], self.operator)
            except ReadFailure as exc:
                self.undo_journal[str(row["step"])].update(status="failed", error=READ_FAILED)
                return self._stop_read(exc, scope="undo")
            except OperationError as exc:
                self.undo_journal[str(row["step"])].update(status="failed", error=exc.raw)
                self.status = "failed"
                self.error = {"raw": exc.raw, "explanation": exc.explanation, "differences": getattr(exc, "differences", [])}
                if evidence := getattr(exc, "hostname_verification", None):
                    self.error["hostname_verification"] = evidence
                    self.undo_journal[str(row["step"])]["hostname_verification"] = evidence
                self._event("模拟撤销停止，保留现场", error=self.error)
                return self.report()
            self.undo_journal[str(row["step"])].update(status="completed", completed_at=now(), reused=result.get("already_restored", False))
            if evidence := result.get("hostname_verification"):
                self.undo_journal[str(row["step"])]["hostname_verification"] = evidence
            self._event("已执行模拟撤销", rollback_step=row["step"], undo_method=result["undo_method"], changes=result["changes"])
        self.status = "rolled_back"
        self._event("模拟撤销完成")
        return self.report()

    def report(self):
        state_exporter = getattr(self.environment, "export_state", None)
        rollback = self.rollback_plan()
        return clean({"schema_version": 1, "mode": "live" if self.is_live else "simulation", "simulation": not self.is_live, "phase": self.phase, "status": self.status, "current_step": self.current_step,
                      "current_substep": self.current_substep, "operator": self.operator, "plan_fingerprint": self._approved_plan,
                      "steps": deepcopy(self.steps), "log": deepcopy(self.log), "events": deepcopy(self.events),
                      "final_findings": [f.to_dict() for f in self.final_findings], "error": self.error, "host_state": self._host_state(),
                      "changes": SimulatedEnvironment.diff(self.initial, self.snapshot), "snapshot": self.snapshot.to_dict(), "baseline": self.initial.to_dict(),
                      "plan": deepcopy(self.plan), "initial_confirmations": self.confirmations, "manual_states": self.manual_states,
                      "final_confirmations": self.final_confirmations, "rollback": rollback, "undo_progress": self.undo_progress(rollback), "acceptance": self.acceptance,
                      "simulated_manual_events": getattr(self.environment, "external_events", []), "backend_state": state_exporter() if state_exporter else {},
                      "expected_state_fingerprint": self._expected_state, "manual_done": self._manual_done, "health_retests": self.environment.health_retests,
                      "undo_journal": self.undo_journal, "pause_reason": self.pause_reason, "paused_after": self.paused_after, "vmk_device_notes": self.vmk_device_notes(),
                      "address_plan":self.address_plan,"preparation_checklist":self.preparation_checklist,
                      "fingerprint_version": FINGERPRINT_VERSION, "boundary_snapshot": self._boundary_snapshot.to_dict(), "approved_plan": self._approved_plan_values,
                      "reconfirmation": self.reconfirmation,
                      "step_baselines": {str(k): v.to_dict() for k, v in self._baselines.items()}})

    @classmethod
    def restore(cls, report: dict, *, backend, allowed_vcenters=None, event_callback=None):
        if report.get("mode") != "live" or report.get("simulation") is not False:
            raise PermissionError("模拟记录不能恢复成真实执行")
        snapshot = backend.read()
        require_allowed(snapshot, allowed_vcenters)
        saved = Snapshot.from_dict(report["snapshot"])
        for key, attribute in (("vc.about", "instance_uuid"), ("cluster.identity", "id"), ("new.identity", "uuid")):
            old, new = saved.get(key, {}).get(attribute), snapshot.get(key, {}).get(attribute)
            if not old or not new or old != new:
                raise PermissionError("执行记录与当前 vCenter／集群／新主机身份不一致，禁止恢复")
        if report["plan"].get("new_host") != snapshot.origin.get("new_host"):
            raise PermissionError("执行记录的新主机地址与当前目标不一致")
        result = cls(snapshot, deepcopy(report["plan"]), operator=report.get("operator", "工程师"),
                     confirmations=report.get("initial_confirmations"), manual_states=report.get("manual_states"),
                     backend=backend, allowed_vcenters=allowed_vcenters, event_callback=event_callback)
        result.initial = Snapshot.from_dict(report["baseline"])
        backend.initial = result.initial
        result.steps = deepcopy(report["steps"])
        result.current_step = int(report["current_step"])
        result.current_substep = report.get("current_substep", "")
        result.status = "failed" if report["status"] == "running" else report["status"]
        result.phase = report.get("phase", "execute")
        result.error = report.get("error")
        result.events = deepcopy(report.get("events", []))
        result.undo_journal = restored_journal(report)
        result.pause_reason, result.paused_after = report.get("pause_reason"), report.get("paused_after")
        result.address_plan = deepcopy(report.get("address_plan",[]))
        result.preparation_checklist = deepcopy(report.get("preparation_checklist",[]))
        if result.undo_started():
            result.phase = "undo"
            result.pause_reason, result.paused_after = None, None
        result.final_findings = [Finding(**{k: v for k, v in row.items() if k in Finding.__dataclass_fields__}) for row in report.get("final_findings", [])]
        result.final_confirmations = deepcopy(report.get("final_confirmations", {}))
        result._approved_plan = report.get("plan_fingerprint", "")
        result._expected_state = report.get("expected_state_fingerprint", "")
        result._baselines = {int(k): Snapshot.from_dict(v) for k, v in report.get("step_baselines", {}).items()}
        result._manual_done = bool(report.get("manual_done"))
        result.acceptance = report.get("acceptance")
        last = report.get("boundary_snapshot") or next((r.get("after") for r in reversed(result.steps) if r.get("after") and r.get("status") in ("完成", "跳过")), report.get("snapshot"))
        result._boundary_snapshot = Snapshot.from_dict(last)
        result._approved_plan_values = deepcopy(report.get("approved_plan", report["plan"]))
        if report.get("fingerprint_version") != FINGERPRINT_VERSION:
            result._expected_state = result._state_fingerprint(result._boundary_snapshot)
        result.reconfirmation = deepcopy(report.get("reconfirmation"))
        if result.status == "blocked" and result.current_step > 1 and result.error and result.error.get("raw") == "PlanOrStateChanged":
            result.error = {"raw": "StageRecheckBlocked", "explanation": "旧记录的中途重新核查被阻断；用 --continue 按当前执行阶段再次核查"}
        backend.log = deepcopy(report.get("log", []))
        backend.health_retests = int(report.get("health_retests", 0))
        if hasattr(backend, "restore_state"):
            backend.restore_state(report.get("backend_state", {}))
        return result


ExecutionEngine = SimulationEngine
