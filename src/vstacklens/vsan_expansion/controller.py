"""Read-only workflow state, confirmation invalidation and audit timeline."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from uuid import uuid4

from .checks import cluster_checks, host_checks
from .model import Finding, Snapshot, digest, now
from .read_status import ReadFailure, comparable_read_value, note_auxiliary_failures, require_read, unread_auxiliary
from .planning import build_plan, future_steps, manual_steps, network_template, validate_plan
from .planning.preparation import (RECOMMENDED, PARTIES, manual_fingerprint, automatic_state, checklist, missing_required, address_table)
from .store import Repository
from .store.repository import read_json


class Controller:
    def __init__(self, repository: Repository | None = None):
        self.repository = repository or Repository()
        self.repo = self.repository
        self.snapshot: Snapshot | None = None
        self.baseline: Snapshot | None = None
        self.plan: dict = {}
        self.findings: list[Finding] = []
        self.confirmations: dict = {}
        self.manual_states: dict = {}
        self.needs_refresh = False
        self.read_failure = ""
        self.drift: list[dict] = []
        self.record_id = uuid4().hex
        self.saved_path: Path | None = None
        self.saved_fingerprint = ""
        self._manual_catalog: dict = {}
        self._execution_log_count = 0
        self._execution_event_count = 0
        self._execution_step_signatures = {}

    def _event(self, event: str, value: dict) -> None:
        value = deepcopy(value)
        for finding in value.get("findings", []):
            finding["evidence_keys"] = list(finding.pop("evidence", {}))
        self.repository.record(self.record_id, event, value)

    def record_execution(self, report: dict) -> None:
        """Persist credential-free execution reports with immutable snapshots."""
        simulated = report.get("mode") == "simulation" and report.get("simulation") is True
        real = report.get("mode") == "live" and report.get("simulation") is False
        if not (simulated or real):
            raise ValueError("执行记录必须明确标记真实或模拟模式")
        self.repository.save_execution_state(self.record_id, report)
        value = deepcopy(report)
        all_logs = value.get("log", [])
        all_events = value.get("events", [])
        value["log"] = all_logs[self._execution_log_count:]
        value["events"] = all_events[self._execution_event_count:]
        value["log_range"] = [self._execution_log_count, len(all_logs)]
        self._execution_log_count = len(all_logs)
        self._execution_event_count = len(all_events)
        steps = []
        for step in value.get("steps", []):
            signature = digest(step)
            if self._execution_step_signatures.get(step.get("number")) != signature:
                steps.append(step)
                self._execution_step_signatures[step.get("number")] = signature
        value["steps"] = steps
        for finding in value.get("final_findings", []):
            finding["evidence_keys"] = list(finding.pop("evidence", {}))
        self._event("模拟执行" if simulated else "真实执行", {"operator": self.repository.operator, **value})

    @staticmethod
    def _differences(before, after, path="") -> list[dict]:
        if before == after:
            return []
        if isinstance(before, dict) and isinstance(after, dict):
            rows = []
            for key in sorted(set(before) | set(after)):
                rows.extend(Controller._differences(before.get(key), after.get(key), f"{path}.{key}".strip(".")))
            return rows
        if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
            rows = []
            for index, (old, new) in enumerate(zip(before, after)):
                rows.extend(Controller._differences(old, new, f"{path}[{index}]"))
            return rows
        return [{"path": path, "before": before, "after": after}]

    def load(self, snapshot: Snapshot, plan: dict | None = None) -> None:
        if plan is not None:
            if plan.get("target", {}).get("id") != snapshot.get("cluster.identity", {}).get("id") or plan.get("new_host") != snapshot.origin.get("new_host"):
                raise ValueError("方案与存档的集群／新主机身份不一致")
        self.snapshot = snapshot
        self.baseline = Snapshot.from_dict(snapshot.to_dict())
        self.plan = deepcopy(plan) if plan is not None else build_plan(snapshot)
        self.record_id = self.plan.get("id") or uuid4().hex
        self.confirmations = {}
        self.manual_states = {}
        self._manual_catalog = {}
        self._execution_log_count = 0
        self._execution_event_count = 0
        self._execution_step_signatures = {}
        self.needs_refresh = False
        self.read_failure = ""
        self.drift = []
        self.evaluate()
        self._event("首次读取", {"origin": snapshot.origin, "snapshot": snapshot.to_dict(), "findings": [f.to_dict() for f in self.findings], "plan": self.plan})

    def evaluate(self) -> list[Finding]:
        if not self.snapshot or self.read_failure:
            self.findings = []
            return []
        try:
            require_read(self.snapshot)
        except ReadFailure as exc:
            self.stop_on_read_failure(str(exc))
            return []
        template = network_template(self.snapshot, self.plan.get("template_host", ""))
        findings = [*cluster_checks(self.snapshot), *host_checks(self.snapshot, template), *validate_plan(self.snapshot, self.plan)]
        self.findings = note_auxiliary_failures(self.snapshot, findings)
        valid = {f.code: f.fingerprint for f in self.findings if f.grade == "confirm"}
        invalidated = [code for code, row in self.confirmations.items() if valid.get(code) != row.get("fingerprint")]
        for code in invalidated:
            previous = self.confirmations.pop(code)
            self._event("现状变化，确认作废", {"code": code, "previous": previous})
        # Manual attestations are bound to the relevant object and current plan.
        manuals = {m["id"]: self._manual_fingerprint(m) for m in self.manuals()}
        for key in list(self.manual_states):
            if self.manual_states[key].get("fingerprint") != manuals.get(key):
                self.manual_states.pop(key)
                self._event("人工步骤变化，核实作废", {"id": key})
        for task in self.manuals():
            automatic = automatic_state(self.snapshot,self.plan,task,self.findings)
            if automatic:
                self.manual_states[task["id"]] = automatic
        return self.findings

    def stop_on_read_failure(self, message):
        self.read_failure = message
        self.needs_refresh = True
        self.findings = []
        self.drift = []

    def recheck(self, snapshot: Snapshot, item_code: str | None = None) -> None:
        try:
            require_read(snapshot)
        except ReadFailure as exc:
            self.stop_on_read_failure(str(exc))
            self._event("重新读取未完成", exc.to_error())
            raise
        previous = self.snapshot
        if previous:
            for key, field in (("vc.about", "instance_uuid"), ("cluster.identity", "id")):
                old_id, new_id = previous.get(key, {}).get(field), snapshot.get(key, {}).get(field)
                if old_id and not new_id:
                    self.needs_refresh = True
                    self._event("重新读取失败，身份未核实", {"snapshot": snapshot.to_dict(), "source": key})
                    raise ValueError("重新读取未能核实 vCenter／集群身份，请重试读取")
                if old_id and new_id and old_id != new_id:
                    raise ValueError("重新读取的 vCenter／集群身份发生变化，请新建方案")
            old_new_host, fresh_host = previous.get("new.identity", {}).get("uuid"), snapshot.get("new.identity", {}).get("uuid")
            if old_new_host and not fresh_host:
                self.needs_refresh = True
                self._event("重新读取失败，新主机身份未核实", {"snapshot": snapshot.to_dict()})
                raise ValueError("重新读取未能核实新主机身份，请重试读取")
            if old_new_host and fresh_host and old_new_host != fresh_host:
                raise ValueError("新主机硬件身份发生变化，请新建方案")
        if previous:
            self.drift = []
            unread = unread_auxiliary(previous, snapshot)
            for key in sorted(set(previous.reads) | set(snapshot.reads)):
                if not previous.known(key) or not snapshot.known(key):
                    continue
                old, new = previous.reads[key], snapshot.reads[key]
                old_value = {"value": comparable_read_value(key, old.value, unread), "status": old.status, "error": old.error}
                new_value = {"value": comparable_read_value(key, new.value, unread), "status": new.status, "error": new.error}
                if old_value != new_value:
                    self.drift.append({"source": key, "changes": self._differences(old_value, new_value)})
        self.snapshot = snapshot
        self.needs_refresh = False
        self.read_failure = ""
        self.evaluate()
        self._event("重新检查" + (f" {item_code}" if item_code else "全部"), {"snapshot": snapshot.to_dict(), "findings": [f.to_dict() for f in self.findings], "drift": self.drift})

    def confirm(self, code: str, checked: bool, note: str = "") -> None:
        finding = next((f for f in self.findings if f.code == code), None)
        if finding is None or finding.grade != "confirm":
            raise ValueError("只有当前需确认或未能检查项可以确认继续")
        if checked:
            self.confirmations[code] = {"fingerprint": finding.fingerprint, "operator": self.repository.operator, "at": now(), "note": note}
        else:
            self.confirmations.pop(code, None)
        self._event("确认继续" if checked else "撤回确认", {"code": code, "checked": checked, "note": note, "operator": self.repository.operator, "fingerprint": finding.fingerprint})

    def is_confirmed(self, finding: Finding) -> bool:
        return self.confirmations.get(finding.code, {}).get("fingerprint") == finding.fingerprint

    def pending(self, findings: list[Finding] | None = None) -> list[Finding]:
        return [f for f in (self.findings if findings is None else findings) if f.grade == "block" or f.grade == "confirm" and not self.is_confirmed(f)]

    def manuals(self) -> list[dict]:
        if not self.snapshot:
            return []
        current = {m["id"]: m for m in manual_steps(self.snapshot, self.plan, self.findings)}
        self._manual_catalog.update(current)
        for key, step in self._manual_catalog.items():
            if key.startswith("resolve/") or key == "import_license":
                current.setdefault(key, step)
            elif key.startswith("clean/") and key[6:] in self.plan.get("cleanup_disk_ids", []):
                current.setdefault(key, step)
        return list(current.values())

    def _manual_fingerprint(self, step: dict) -> str:
        return manual_fingerprint(self.snapshot,step,self.findings)

    def preparation(self):
        return checklist(self.snapshot,self.plan,self.findings,self.manual_states,self.manuals()) if self.snapshot else []

    def missing_preparation(self):
        return missing_required(self.preparation())

    def address_plan(self):
        return address_table(self.snapshot,self.plan) if self.snapshot else []

    def verify_manual(self, key: str, confirmation_party="工程师", operator=None, note="") -> dict:
        if self.snapshot is None:
            raise ValueError("请先读取环境")
        self.evaluate()
        step = next((m for m in self.manuals() if m["id"] == key), None)
        if step is None:
            raise ValueError("人工步骤已变化，请重新核对")
        who = self.repository.operator if operator is None else str(operator).strip()
        if confirmation_party not in PARTIES or not who:
            raise ValueError("请选择确认方（客户／工程师）并填写确认人")
        verification = step["verification"]
        automatic = automatic_state(self.snapshot,self.plan,step,self.findings)
        if automatic:
            self.manual_states[key] = automatic
            return automatic
        ok, label, detail = False, "未核实", "需要重新读取并验证当前状态"
        if verification.startswith("manual:") or verification == "address_probe":
            ok, label, detail = True, "无法自动核实，已人工确认", "客户／工程师已核对规划地址未被占用" if verification == "address_probe" else verification.removeprefix("manual:")
        elif verification.startswith("check:"):
            f = next((f for f in self.findings if f.code == verification[6:]), None)
            ok = bool(f and f.grade == "pass" and not f.unavailable)
            detail = f.current if f else "对应检查项已不存在，请重新检查"
        elif verification.startswith("disk:"):
            disk = next((d for d in self.snapshot.get("new.disks", []) if d["id"] == verification[5:]), None)
            ok = bool(disk and disk.get("eligible") is True and all(disk.get(k) is False for k in ("boot", "partitions", "vmfs", "claimed")))
            detail = "磁盘资格、分区及归属均已读回核实" if ok else "读取结果仍不满足可用磁盘要求"
        elif verification == "license":
            current = next((f for f in self.findings if f.code == "H-14"), None)
            ok = bool(current and current.grade == "pass")
            detail = current.current if current else "未取得许可数据"
        elif verification == "management_vds":
            vmks = self.snapshot.get("new.network", {}).get("vmks", [])
            management = [v for v in vmks if "management" in v.get("roles", [])]
            ok = bool(management and all(v.get("switch_type") == "vds" for v in management))
            detail = "管理 vmk 已在 vDS，连接状态已读回" if ok else "管理 vmk 尚未迁移到 vDS"
        if ok and label == "未核实":
            label = "已核实"
        state = {"status": "verified" if ok and not verification.startswith("manual:") else "manual" if ok else "pending", "label": label,
                 "confirmation_party":confirmation_party,"operator":who, "at": now(), "note":note,"detail": detail, "fingerprint": self._manual_fingerprint(step)}
        self.manual_states[key] = state
        self._event("人工步骤核实", {"id": key, **state})
        return state

    def steps(self) -> list[dict]:
        return future_steps(self.snapshot, self.plan, self.manuals()) if self.snapshot else []

    def save(self, path: str | Path | None = None) -> Path:
        if self.snapshot is None:
            raise ValueError("尚未读取环境，无法保存方案")
        value = {"schema_version": 1, "id": self.plan["id"], "plan": self.plan, "snapshot": self.snapshot.to_dict(),
                 "baseline": self.baseline.to_dict() if self.baseline else None,
                 "confirmations": self.confirmations, "manual_states": self.manual_states, "manual_steps": self.manuals(),
                 "address_plan":self.address_plan(),"preparation_checklist":self.preparation()}
        self.saved_path = self.repository.save_plan(value, Path(path) if path else None)
        self.saved_fingerprint = digest(self.plan)
        self._event("保存方案", {"plan": self.plan, "confirmations": self.confirmations, "manual_states": self.manual_states,"address_plan":self.address_plan(),"preparation_checklist":self.preparation()})
        return self.saved_path

    def open_plan(self, path: str | Path) -> None:
        value = read_json(path)
        if value.get("schema_version") != 1 or not isinstance(value.get("plan"), dict):
            raise ValueError("不支持的方案格式")
        snapshot = Snapshot.from_dict(value["snapshot"])
        snapshot.origin = {**snapshot.origin, "mode": "archive", "archive": str(Path(path).resolve())}
        self.load(snapshot, value["plan"])
        if value.get("baseline"):
            self.baseline = Snapshot.from_dict(value["baseline"])
        self.confirmations = value.get("confirmations", {})
        self.manual_states = value.get("manual_states", {})
        self._manual_catalog = {m["id"]: m for m in value.get("manual_steps", [])}
        self.evaluate()
        self.needs_refresh = True
        self.saved_path = Path(path)
        self.saved_fingerprint = digest(self.plan)
        self._event("打开已存方案，待重新读取", {"saved_at": value.get("saved_at"), "plan": self.plan})

    def acceptance(self, snapshot: Snapshot | None = None, baseline: Snapshot | dict | None = None) -> dict:
        current = snapshot or self.snapshot
        if current is None:
            raise ValueError("请先读取待验收集群")
        before = baseline or self.baseline
        if isinstance(before, dict):
            before = Snapshot.from_dict(before.get("snapshot", before))
        # Baselines from another environment are not usable comparisons.
        current_id = current.get("cluster.identity", {}).get("id")
        old_id = before.get("cluster.identity", {}).get("id") if before else None
        old_vc = before.get("vc.about", {}).get("instance_uuid") if before else None
        new_vc = current.get("vc.about", {}).get("instance_uuid")
        if before and (not all((old_id, current_id, old_vc, new_vc)) or old_id != current_id or old_vc != new_vc):
            if baseline is not None:
                raise ValueError("基线与当前 vCenter／集群身份不一致，不能比较")
            before = None  # Independent acceptance can read another selected cluster without comparison.
        ids = current.get("cluster.host_ids", [])
        rows = []
        for key in ids:
            prefix = f"host.{key}"
            rows.append({"id": key, "name": current.get(prefix + ".identity", {}).get("name", key),
                         "vsan": current.get(prefix + ".vsan"), "maintenance": current.get(prefix + ".runtime", {}).get("maintenance"),
                         "disk_groups": current.get(prefix + ".disk_groups")})
        capacity = current.get("cluster.capacity", {})
        maintenance = current.get("new.runtime", {}).get("maintenance")
        new_uuid = current.get("new.identity", {}).get("uuid") or (before.get("new.identity", {}).get("uuid") if before else None)
        if maintenance is None and new_uuid:
            new_id = next((key for key in ids if current.get(f"host.{key}.identity", {}).get("uuid") == new_uuid), None)
            if new_id:
                maintenance = current.get(f"host.{new_id}.runtime", {}).get("maintenance")
        result = {"at": now(), "origin": current.origin, "status": "未能完成全部读取" if current.failures or not current_id or not new_vc else "已读取，请核对验收项",
                  "summary": {"nodes": len(ids), "capacity": capacity, "health": current.get("cluster.health"), "objects": current.get("cluster.objects"),
                              "resync": current.get("cluster.resync"), "partition": current.get("cluster.partition"), "policies": current.get("cluster.policies"),
                              "new_host_maintenance": maintenance}, "hosts": rows,
                  "checks": [f.to_dict() for f in cluster_checks(current)], "read_failures": current.failures, "before_after": {}}
        if before:
            old_ids = before.get("cluster.host_ids", [])
            result["before_after"] = {"nodes": {"before": len(old_ids), "after": len(ids)},
                                      "raw_capacity_bytes": {"before": before.get("cluster.capacity", {}).get("total_bytes"), "after": capacity.get("total_bytes")},
                                      "baseline_at": before.captured_at}
        self._event("扩容后验收（只读）", result)
        return result

    def history(self) -> list[dict]:
        return self.repository.records()
