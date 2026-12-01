"""Step journal, explicit confirmations and readback for both execution modes."""
from __future__ import annotations

from contextlib import nullcontext
from datetime import UTC, datetime
from threading import Event

from ..checks.rules import cluster_checks, locator_check, migration_check, new_disk_checks
from ..model import ACCESS, Approval, Snapshot, digest, now
from ..planning.plan import REMOVE_ACTION, REMOVE_NOTE, REMOVE_REVIEW_NOTE, STEPS, Plan, stamp
from ..readers.components import observed_disk_components
from ..readers.live import ReadError
from .gates import (
    describe_condition_review, live_cluster_lock, migration_condition_review, migration_conditions_match, resource_scope,
)
from .live_backend import LiveWriteBackend
from .operations import (ADD, CLEAR, ENTER, ENTER_MODE_SOURCE, EXIT, HEALTH, LED_OFF, LED_ON, REMOVE, RESCAN,
                         ExecutionError, Operation, assert_plan_identity, dispatched_step_five, exit_context,
                         in_approved_maintenance, legacy_remove_failure, maintenance_mode_for, new_context, new_devices,
                         new_review, old_absent, operation, partition_context, record_maintenance_mode,
                         removal_block_reason, same_group, target_member_names)
from .scenarios import ADDRESS, INSTANCE, SCENARIOS, fixture
from .simulation import SimulatedBackend
from .state import MaintenanceCapacityReview, Run, StepRecord

TERMINAL = {"completed", "rolled_back"}


Stop = ExecutionError
REMOVE_REVIEW_STATES = {"awaiting_remove_review", "removal_handoff"}


def describe_removal_review(review):
    if not review:
        return ""
    data = review["observation"]
    objects = data["objects"]
    lines = [f"目标 {data['host_id']} / {data['disk_name']} / {data['disk_uuid']}",
             f"原组 {data['group_id']} · 采集 {review['read_at']}",
             f"来源 {data['source']} · 不可访问 {data['inaccessible']} · 降级 {data['degraded']}"]
    if data["reason"]:
        lines.append(data["reason"])
    if objects is None:
        lines.append("未取得目标盘的对象与组件清单")
    else:
        lines.append(f"接口列出的对象 {len(objects)} 个")
        lines.extend(f"{object_id} · 组件 {'、'.join(components) or '未读到'}"
                     for object_id, components in objects.items())
    if approval := review.get("approval"):
        lines.append(f"已交接 {approval['by']} · {approval['at']} · {approval['note']}")
    return "\n".join(lines)


class Engine:
    def __init__(self, repository, run: Run, backend, *, poll_seconds=0.0, on_update=None):
        self.real = isinstance(backend, LiveWriteBackend)
        if (self.real and run.plan.baseline.origin != "live" or not self.real and
                (type(backend) is not SimulatedBackend or run.plan.baseline.origin != "simulation")):
            raise PermissionError("记录来源与显式执行模式不一致")
        self.repo = repository
        self.record = run
        self.backend = backend
        self.poll_seconds = max(0.0, float(poll_seconds))
        self.on_update = on_update or (lambda _run: None)
        self.pause = Event()
        self.path = None

    @classmethod
    def start(cls, repository, plan: Plan, *, initial: Snapshot | None = None, live_backend=None, **options):
        if live_backend is None and (plan.baseline.origin != "simulation" or plan.scenario not in SCENARIOS):
            raise PermissionError("真实方案必须明确开启真实模式")
        if live_backend is not None and (not isinstance(live_backend, LiveWriteBackend)
                or plan.baseline.origin != "live" or digest(live_backend.plan) != digest(plan) or initial is not None):
            raise PermissionError("真实执行必须绑定本次选定的只读方案")
        plan = plan.seal_input(repository.operator)
        run = Run.new(plan, repository.operator, plan.scenario or "live")
        if live_backend:
            live_backend.plan = plan
            host = plan.target()[0]
            run.approved_estimate = host.estimates.get(plan.migration) if host else None
            history = repository.resource_history(plan.id)
            if history:
                if history[-1].scope != resource_scope(plan) or history[-1].state not in {"completed", "external_results", "failed"}:
                    raise PermissionError("预检仍待核对或范围已改变")
                run.preflight_round = history[-1].id
                for round_ in history:
                    run.calls.extend({**call, "round_id": round_.id} for call in round_.calls)
        with repository.lock(run.id):
            backend = live_backend
            if backend is None:
                seed = initial if initial is not None else fixture(plan.scenario)
                backend = SimulatedBackend.new(repository, run.id, seed, plan.scenario)
            engine = cls(repository, run, backend, **options)
            engine._save()
        return engine

    @classmethod
    def load(cls, repository, record_id, *, live_backend=None, **options):
        record = repository.load_run(record_id)
        if record.plan.baseline.origin == "live":
            if not isinstance(live_backend, LiveWriteBackend) or digest(live_backend.plan) != record.plan_digest:
                raise PermissionError("恢复真实记录需要明确开启真实模式并提供同一会话")
            backend = live_backend
        else:
            if live_backend is not None:
                raise PermissionError("演练记录不能切换为真实执行")
            backend = SimulatedBackend.load(repository, record_id)
        return cls(repository, record, backend, **options)

    def _save(self):
        self.path = self.repo.save_run(self.record)
        self.on_update(self.record)

    def request_pause(self):
        self.pause.set()

    def _checkpoint(self):
        if self.pause.is_set():
            raise Stop("paused", "已暂停。继续时先读回任务及目标状态")

    def _read(self):
        for attempt in range(2):
            try:
                snapshot = self.backend.read(self.record)
                self.record.last_read = snapshot
                return snapshot
            except (TimeoutError, ConnectionError, OSError, ReadError) as exc:
                self.record.note("读取异常", step=self.record.step, attempt=attempt + 1, error=str(exc))
                if attempt == 1 or not isinstance(exc, TimeoutError):
                    raise Stop("read_failed", "读取失败，请重新核查") from exc
        raise AssertionError("读取重试状态不一致")

    def _operate(self, task):
        shared_scope = self.repo.lock(live_cluster_lock(self.record.plan)) if self.real else nullcontext()
        with shared_scope, self.repo.lock(self.record.id):
            if digest(self.repo.load_run(self.record.id)) != digest(self.record):
                raise ValueError("另一会话已更新此记录，请重新打开")
            # Keep the hardware-side simulation checkpoint independent of journal
            # updates. It may be ahead if a prior process stopped mid-dispatch.
            if not self.real:
                self.backend = SimulatedBackend.load(self.repo, self.record.id)
            try:
                task()
            except Stop as exc:
                self.record.status, self.record.message = exc.status, str(exc)
                self.record.note("停在当前步骤", step=self.record.step, status=exc.status, reason=str(exc))
            except (ReadError, TimeoutError, ConnectionError) as exc:
                self.record.status, self.record.message = "read_failed", str(exc)
                self.record.note("读取失败", step=self.record.step, reason=str(exc))
            except (ValueError, PermissionError) as exc:
                self.record.status, self.record.message = "blocked", str(exc)
                self.record.note("操作被拒绝", step=self.record.step, reason=str(exc))
            if self.real and self.record.status in {"failed", "blocked", "read_failed", "uncertain"} and self.backend.last_read is not None:
                self.record.last_read = self.backend.last_read
            r = self.record
            current = r.last_read
            if self.real and current:
                record_maintenance_mode(r, current)
            host = current.host(r.plan.host_id) if current else None
            r.condition_review = migration_condition_review(r, current, host) if r.status == "reconfirm" and host else None
            self._save()
            self.pause.clear()
        return self.record

    def candidates(self, snapshot=None):
        current = snapshot or self.record.last_read
        if current is None and not self.real:
            current = self.backend.state.snapshot
        return new_devices(current, self.record.plan.baseline) if current else []

    def observe_waiting(self):
        snapshot = self.backend.read(self.record)
        host = assert_plan_identity(self.record, snapshot)
        if host.maintenance is False:
            def stop_on_exit():
                self.record.last_read = snapshot
                self._require_maintenance(host)
            self._operate(stop_on_exit)
        return snapshot

    def _issued(self, op):
        if not self.real:
            return op.key in self.backend.state.receipts
        expected = op.model_dump(mode="json")
        return any(row.get("key") == op.key and row.get("dispatch_at") and row.get("operation") == expected
                   for row in self.record.calls)

    def _pending_write(self):
        if not self.real:
            return self.backend.state.active_task is not None
        return any(row.get("dispatch_at") and row.get("status") not in {"verified", "task_failed", "rejected"}
                   and row.get("operation", {}).get("phase") == "execute" for row in self.record.calls)

    def _require_maintenance(self, host):
        if host.maintenance is False:
            if self.real:
                self.record.maintenance_lost = True
            raise Stop("blocked", "主机已退出维护模式，停止后续操作，请核对现场")
        if not in_approved_maintenance(self.record, host):
            if self.record.maintenance_lost:
                raise Stop("blocked", "本记录已观察到退出维护模式，请人工接管")
            if host.maintenance is None:
                raise Stop("blocked", "主机维护状态未读到，请重新核对")
            raise Stop("blocked", "主机在维护，迁移方式未读到或与本方案不符")


    def _pending(self, rows, *, context, overrides, blocked_status="blocked"):
        for row in rows:
            if row.grade == "block":
                raise Stop(blocked_status, f"{row.code} {row.label} · {row.title} · {row.current}。{row.remedy}")
        for row in rows:
            approval = overrides.get(row.code) or self.record.plan.risks.get(row.code)
            if row.grade == "confirm" and (not approval or not approval.valid(context(row))):
                raise Stop("reconfirm", f"{row.code} {row.title}待确认 · {row.current}。{row.remedy}")

    def _check_site(self, s):
        r = self.record
        plan = r.plan
        host = assert_plan_identity(r, s)
        _, old, original = plan.target()
        if host.auto_claim is not False:
            raise Stop("blocked", "自动认领未确认关闭")
        if r.step >= 4 and r.step < 13:
            exiting = r.step == 12 and self._issued(operation(r, EXIT))
            if not exiting:
                self._require_maintenance(host)
        full = set(original.members)
        removed = full - {old.name}
        expected = removed if r.done(5) else full
        if r.done(9):
            expected = expected | {r.new_disk.name}
        members = target_member_names(r, s)
        if r.step == 5 and self._issued(operation(r, REMOVE, side="old")) and members == removed:
            expected = removed
        if (r.step == 9 and r.new_disk and self._issued(operation(r, ADD, side="new"))
                and members == removed | {r.new_disk.name}):
            expected = members
        if not same_group(r, s, expected):
            raise Stop("blocked", "本次读回的原缓存盘、原磁盘组或成员与已完成步骤不符")
        if not r.done(5):
            disk = host.disk(old.name)
            if old.name in expected and (disk.state != old.state or disk.present != old.present or disk.location != old.location):
                raise Stop("blocked", "原盘状态或位置变化，须重新核对目标")
        if r.done(6) and not old_absent(host, old, s):
            raise Stop("blocked", "原盘在现场换盘后仍可见或其状态未读到")
        if r.done(8) and not r.done(9) and not self._pending_write() and r.new_disk.name not in expected:
            self._current_new(s)
        return host

    def _cluster_rows(self, s, host):
        r = self.record
        owned_sync = (self._pending_write() or r.step == 10 and r.done(9)) if self.real else bool(
            self.backend.state.active_task or self.backend.state.sync_ticks)
        return cluster_checks(s, host, r.plan.target()[1], expected_sync=owned_sync)

    def _recheck(self, s, *, initial=False):
        r = self.record
        plan = r.plan
        host = self._check_site(s)
        self._pending(self._cluster_rows(s, host), context=plan.risk_context, overrides=r.updated_risks)
        exit_observed = r.step == 12 and host.maintenance is False and self._issued(operation(r, EXIT))
        if not exit_observed and not migration_conditions_match(r, s, host):
            message = ("维护条件超出批准范围，请核对批准值和本次读回" if host.maintenance is True
                       else "迁移预估、可用空间或成员发生变化。请取得新预估并重新确认")
            raise Stop("reconfirm", message)
        if initial:
            visible = plan.required_findings(s)
            self._pending(visible, context=plan.risk_context, overrides=r.updated_risks)
            if r.done(1) is False and plan.approval_errors():
                raise Stop("blocked", "\n".join(plan.approval_errors()))
        return host

    def _begin(self, number, snapshot):
        r = self.record
        key = f"{r.phase}:{number}"
        if key not in r.steps:
            r.steps[key] = StepRecord(started_at=now(), before=snapshot)
            self._save()

    def _finish(self, number, snapshot, note="读回核对通过"):
        r = self.record
        row = r.steps[f"{r.phase}:{number}"]
        row.ended_at, row.after, row.note = now(), snapshot, note
        if number == 3:
            record_maintenance_mode(r, snapshot)
            _, source = maintenance_mode_for(r, snapshot.host(r.plan.host_id))
            if source == ENTER_MODE_SOURCE:
                row.note = f"维护状态已读回，迁移方式来源为{source}"
        r.note("步骤完成", phase=r.phase, step=number, note=row.note)
        self._save()

    def _send(self, method, *, side=None):
        r = self.record
        op = operation(r, method, side=side)
        if self.real:
            return self._send_live(op)
        sent = next((line for line in reversed(r.calls) if line["key"] == op.key and
                     line["status"] in {"reserved", "sent", "verified"}), None)
        if sent is not None and sent["operation"] != op.model_dump(mode="json"):
            raise Stop("blocked", "中断前的操作对象或参数与当前确认不一致")
        if sent is None:
            sent = {"key": op.key, "operation": op.model_dump(mode="json"), "status": "reserved", "started_at": now()}
            r.calls.append(sent)
            self._save()  # intent first, including the one-time health retest
        if op.key not in self.backend.state.receipts:
            if sent["status"] != "reserved":
                raise Stop("failed", "已有发出记录但未能读取模拟回执，保留现场")
            try:
                self.backend.apply(op, r, [(ADDRESS, INSTANCE), *self.repo.allowed_vcenters])
            except (ValueError, PermissionError) as exc:
                sent.update(status="rejected", error=str(exc), ended_at=now())
                self._save()
                raise
        if sent["status"] != "verified":
            sent["status"] = "sent"
            sent["receipt_at"] = self.backend.state.receipts[op.key]
            self._save()
        while self.backend.state.active_task:
            if self.backend.state.active_task.op.key != op.key:
                raise Stop("failed", "现场待观察任务不属于当前操作")
            self._observe_tick()
        fault = self.backend.state.task_errors.get(op.key)
        if fault:
            sent.update(status="task_failed", task_state="error", error=fault, ended_at=now())
            self._save()
            raise Stop("failed", fault)
        snapshot = self._read()
        if not self.backend.verified(op, r, snapshot):
            raise Stop("failed", f"{STEPS[r.step]}读回不一致，保留现场")
        if sent["status"] != "verified":
            sent.update(status="verified", ended_at=now(), readback_at=snapshot.captured_at)
            self._save()
        return snapshot

    def _send_live(self, op):
        r = self.record
        legacy = legacy_remove_failure(r, op)
        entry = next((row for row in reversed(r.calls) if row.get("key") == op.key
                      and row.get("status") != "rejected" and row is not legacy), None)
        if entry and entry.get("operation") != op.model_dump(mode="json"):
            raise Stop("blocked", "恢复记录中的对象或参数与本次确认不一致")
        if entry is None:
            entry = dict(key=op.key, operation=op.model_dump(mode="json"), status="reserved", started_at=now())
            if legacy is not None:
                entry["retry_of"] = legacy["task_id"]
            r.calls.append(entry)
            self._save()
        if entry["status"] == "reserved":
            try:
                self.backend.apply(op, r, self.repo.allowed_vcenters, save=self._save, checkpoint=self._checkpoint)
                r.last_read = self.backend.last_read
            except PermissionError as exc:
                if not entry.get("dispatch_at"):
                    entry.update(status="rejected", error=str(exc), ended_at=now())
                    self._save()
                raise
        if entry["status"] == "task_failed":
            raise Stop("failed", "该步骤的原 Task 已失败，请检查已保存的错误与现场")
        if entry["status"] in {"dispatching", "uncertain"}:
            self._read()
            raise Stop("uncertain", "无法确认上一步是否已执行。已读取现场，等待工程师确认")
        while entry["status"] == "sent":
            self._checkpoint()
            try:
                _, snapshot = self.backend.poll_task(op, entry, run=r)
            except ExecutionError:
                self._save()
                raise
            r.last_read = snapshot
            if op.method not in {ENTER, EXIT}:
                self._require_maintenance(assert_plan_identity(r, snapshot))
            self._save()
            if entry["status"] == "sent":
                self._wait_interval()
        if entry["status"] not in {"returned", "verified"}:
            raise Stop("uncertain", "无法确认上一步是否已执行。调用记录不完整")
        if entry["status"] == "returned" and op.method in {ENTER, REMOVE}:
            # The Task may finish before cluster sync observations converge.
            self._sync(require_maintained=op.method != ENTER)
        for _ in range(6):
            snapshot = self._read()
            host = assert_plan_identity(r, snapshot)
            if op.method not in {ENTER, EXIT}:
                self._require_maintenance(host)
            if self.backend.verified(op, r, snapshot, entry):
                entry.update(status="verified", ended_at=now(), readback_at=snapshot.captured_at)
                self._save()
                return snapshot
            self._wait_interval()
        raise Stop("failed", f"{STEPS[r.step]}的原调用已返回，当前读回未核实。继续只核对该调用")

    def _observe_saved_call(self, snapshot, *, resume_remove=False):
        """On resume observe a persisted Task even if the fresh site will block."""
        if not self.real:
            return snapshot
        run = self.record
        host = assert_plan_identity(run, snapshot)
        if 4 <= run.step <= 12 and host.maintenance is False:
            exiting = run.step == 12 and self._issued(operation(run, EXIT))
            if not exiting:
                run.maintenance_lost = True
        entries = [row for row in run.calls
                   if row.get("dispatch_at") and row.get("operation", {}).get("phase") == run.phase
                   and row["operation"]["step"] == run.step
                   and row.get("status") in {"dispatching", "uncertain", "sent", "task_failed"}]
        legacy = legacy_remove_failure(run, operation(run, REMOVE, side="old")) if resume_remove and run.step == 5 else None
        for entry in entries:
            if entry is legacy:
                continue  # The write gate rereads this exact failed Task before a new attempt.
            op = Operation.model_validate(entry["operation"])
            if op != operation(run, op.method, side=op.side):
                raise Stop("blocked", "恢复所用的调用记录与确认方案不一致")
            if entry["status"] in {"dispatching", "uncertain"}:
                raise Stop("uncertain", "无法确认上一步是否已执行。现场已重新读取")
            if entry["status"] == "task_failed":
                raise Stop("failed", "原 Task 已失败，参见已保存错误")
            try:
                _, snapshot = self.backend.poll_task(op, entry, run=run)
                run.last_read = snapshot
            finally:
                self._save()
        return snapshot

    def _wait_interval(self):
        self._checkpoint()
        if self.poll_seconds:
            self.pause.wait(self.poll_seconds)
        self._checkpoint()

    def _observe_tick(self):
        self._wait_interval()
        if not self.real:
            self.backend.advance_observation(self.record)
        snapshot = self._read()
        if self.record.step >= 4:
            self._require_maintenance(assert_plan_identity(self.record, snapshot))
        self._save()

    def _sync(self, *, require_maintained=True):
        if self.real:
            while True:
                self._checkpoint()
                snapshot = self._read()
                host = assert_plan_identity(self.record, snapshot)
                if require_maintained:
                    self._require_maintenance(host)
                if not snapshot.sync or snapshot.sync.objects is None or snapshot.sync.bytes is None:
                    raise Stop("read_failed", "同步读数未取得，保留现场")
                self._save()
                if snapshot.sync.idle:
                    return snapshot
                self._wait_interval()
        while self.backend.state.sync_ticks:
            self._observe_tick()
        snapshot = self._read()
        if not snapshot.sync or not snapshot.sync.idle:
            raise Stop("blocked", "重新同步未完成或剩余对象／字节未读到")
        return snapshot

    def _current_new(self, snapshot):
        r = self.record
        _, old, group = r.plan.target()
        host = snapshot.host(r.plan.host_id)
        candidates = self.candidates(snapshot)
        local = [disk for hid, disk in candidates if hid == host.id]
        foreign = [disk.name for hid, disk in candidates if hid != host.id]
        if not r.new_disk:
            if not local:
                reason = "新盘出现在另一台主机" if foreign else "未读到同一主机的新盘"
            else:
                reason = f"观察到 {len(local)} 块候选，按 NAA 和序列号选定并确认新盘"
            raise Stop("awaiting_new_disk", reason)
        matches = [disk for disk in local if disk.name == r.new_disk.name]
        if (r.step == 8 and not r.done(8) and len(matches) == 1 and matches[0].same_device(r.new_disk)
                and new_context(matches[0]) != new_context(r.new_disk)):
            raise Stop("awaiting_new_disk", "同一新盘的核验条件已变化，请重新具名核验")
        if len(matches) != 1 or new_context(matches[0]) != new_context(r.new_disk):
            raise Stop("blocked", "已确认新盘的身份或位置变化，请检查当前候选")
        disk = matches[0]
        for baseline_host in r.plan.baseline.hosts or []:
            for existing in baseline_host.disks or []:
                if disk.shares_identifier(existing):
                    raise Stop("blocked", "新盘标识与基线设备重复，不能将其加入原组")
        if not r.new_approval.valid(new_context(disk)):
            raise Stop("awaiting_new_disk", "新盘身份待工程师确认")
        for row in new_disk_checks(snapshot, host, old, group, local, disk, selected=True):
            if row.grade == "block":
                raise Stop("blocked", f"{row.code} {row.label} · {row.title} · {row.current}")
            context = partition_context(disk) if row.code == "DN-05" else new_context(disk)
            approved = r.new_risks.get(row.code)
            if row.grade == "confirm" and (not approved or not approved.valid(context)):
                raise Stop("awaiting_new_disk", f"{row.code} {row.label} · {row.title} · {row.current}。请重新具名核验")
        return disk

    def _lights_off(self):
        r = self.record
        for side, disk in (("old", r.plan.target()[1]), ("new", r.new_disk)):
            if not disk:
                continue
            op = operation(r, LED_OFF, side=side)
            lit = self.backend.lit(r, r.last_read) if self.real else self.backend.state.lit
            if disk.name in lit or self._issued(op):
                self._send(LED_OFF, side=side)
        return self._read()

    def _final_check(self, snapshot, *, in_maintenance):
        r = self.record
        host = assert_plan_identity(r, snapshot)
        if in_maintenance:
            self._require_maintenance(host)
        _, old, group = r.plan.target()
        replacement = host.disk(r.new_disk.name) if r.new_disk else None
        expected = set(group.members) - {old.name}
        if replacement:
            expected.add(replacement.name)
        final_group = host.group(group.id)
        used = [host.disk(n) for n in final_group.members] if final_group else []
        before = sum(r.plan.target()[0].disk(n).capacity for n in group.members)
        after = sum(d.capacity for d in used) if used and all(d and d.capacity for d in used) else None
        valid = (host.maintenance is in_maintenance and replacement and replacement.present is True
                 and replacement.role == "capacity" and replacement.vsan_uuid and replacement.qualification == "inUse"
                 and replacement.capacity >= old.capacity and same_group(r, snapshot, expected)
                 and after is not None and after >= before and snapshot.inaccessible == snapshot.degraded == 0
                 and snapshot.health_color == "green" and snapshot.health is not None
                 and all(row.status in {"green", "info", "skipped"} for row in snapshot.health)
                 and snapshot.partitioned is False
                 and snapshot.sync and snapshot.sync.idle and snapshot.policy_noncompliant is not None
                 and set(snapshot.policy_noncompliant) <= set(r.plan.baseline.policy_noncompliant or [])
                 and (any(row.get("status") == "verified" and row.get("operation", {}).get("method") == HEALTH
                          for row in r.calls) if self.real else self.backend.state.health_retests == 1))
        if not valid:
            raise Stop("blocked", "最终读回未满足原组、新盘、容量、同步与健康验收条件")
        if not migration_conditions_match(r, snapshot, host):
            if in_maintenance:
                raise Stop("reconfirm", "退出前容量或迁移条件超出批准范围，请核对本次读回")
            comparison = describe_condition_review(migration_condition_review(r, snapshot, host))
            raise Stop("blocked", "退出维护后的容量及条件尚未核实，请继续读取验收。\n" + comparison)
        if not in_maintenance and snapshot.capacity_total < r.plan.baseline.capacity_total:
            raise Stop("blocked", "退出维护后集群总容量尚未恢复至方案基线，请继续读取验收")
        return {"模式": "真实维护" if self.real else "离线演练", "原组": group.id, "原成员": group.members, "当前成员": final_group.members,
                "原组容量字节": before, "改后组容量字节": after, "健康": snapshot.health_color,
                "不可访问": snapshot.inaccessible, "降级": snapshot.degraded, "同步对象": snapshot.sync.objects,
                "策略不合规": snapshot.policy_noncompliant, "已退出维护": not in_maintenance}

    def _step(self, number, s):
        r = self.record
        host = s.host(r.plan.host_id)
        old = r.plan.target()[1]
        if number == 3:
            enter = operation(r, ENTER)
            if host.maintenance is True and not self._issued(enter):
                r.maintenance_owned = False
                return s, "读回已在维护，沿用已确认的实际方式"
            result = self._send(ENTER)
            r.maintenance_owned = True
            return result, "维护状态与迁移方式读回一致"
        if number == 4:
            disk = host.disk(old.name)
            if (disk.present and disk.locator_supported is True and disk.locator_on is False
                    or self._issued(operation(r, LED_ON, side="old"))):
                return self._send(LED_ON, side="old"), "定位灯状态由本次模拟读回验证"
            row = locator_check(disk)
            approval = r.updated_risks.get(row.code) or r.plan.risks.get(row.code)
            if not approval or not approval.valid(r.plan.risk_context(row)) or not approval.note.strip():
                raise Stop("reconfirm", "定位灯未能核实，按盘位或序列号重新确认目标并补充定位依据")
            return s, "已记录人工替代定位依据"
        if number == 5:
            if issue := removal_block_reason(r, host):
                if issue == REMOVE_REVIEW_NOTE and r.plan.migration == ACCESS:
                    r.removal_review = self._read_removal_review()
                    raise Stop("awaiting_remove_review", issue)
                raise Stop("blocked", issue)
            return self._send(REMOVE, side="old"), REMOVE_NOTE + "。原组保留且目标已不再属于原组"
        if number == 6:
            if not r.swap.valid(self._swap_context()):
                message = ("请人工关机换盘、开机，随后核对主机已连接且仍在维护"
                           if r.plan.replacement_method == "powered_off" else "等待现场热插拔，核对旧盘已拔出且新盘已插入")
                raise Stop("awaiting_swap", message)
            if not self.real:
                self.backend.observe_swap(r)
            snapshot = self._read()
            host = assert_plan_identity(r, snapshot)
            self._require_maintenance(host)
            if not old_absent(host, old, snapshot):
                raise Stop("awaiting_swap", "未能确认旧盘已从本主机消失")
            return snapshot, "软件读到旧盘不再可见，新盘身份待确认"
        if number == 7:
            return self._send(RESCAN), "重扫完成后重新取得设备盘点"
        if number == 8:
            disk = self._current_new(s)
            if r.locate_new and (not disk.locator_on or self._issued(operation(r, LED_ON, side="new"))):
                s = self._send(LED_ON, side="new")
                disk = self._current_new(s)
            clear = operation(r, CLEAR, side="new")
            if disk.partitions or self._issued(clear):
                s = self._send(CLEAR, side="new")
                disk = self._current_new(s)
            if disk.eligible is not True or disk.partitions != []:
                raise Stop("blocked", "清理后的无分区和 vSAN 资格未通过")
            return s, "新盘身份、用途、介质、容量及资格复核完成"
        if number == 9:
            return self._send(ADD, side="new"), "读回新盘已加入原缓存盘对应的磁盘组"
        if number == 10:
            self._sync()
            return self._send(HEALTH), "同步完成并取得本次一次健康复测结果"
        if number == 11:
            result = self._lights_off()
            self._final_check(result, in_maintenance=True)
            return result, "原组、新盘、健康与同步读回通过"
        return s, "检查和具名前置确认已保存"

    def execute(self, *, stop_after=None):
        if self.record.phase == "undo":
            raise ValueError("撤销已开始，只能继续撤销")
        if stop_after is not None and not 1 <= stop_after <= 11:
            raise ValueError("--stop-after 应为 1 至 11，退出维护需单独操作")
        def work():
            r = self.record
            if r.status in TERMINAL or r.status == "removal_handoff":
                return
            if r.status == "failed":
                failed = legacy_remove_failure(r, operation(r, REMOVE, side="old"))
                if (failed is None or dispatched_step_five(r) != [failed] or self._pending_write()
                        or r.swap.confirmed or not all(r.done(step) for step in range(1, 5))):
                    raise Stop("failed", "原失败尚无可重试结论，请工程师核对保存的 Task 与现场")
            if stop_after is not None and r.done(stop_after):
                raise Stop("requested_stop", f"第 {stop_after} 步已完成。本次没有推进")
            if r.done(12):
                self._accept()
                return
            r.status = "running"
            for number in range(1, 12):
                if r.done(number):
                    continue
                self._checkpoint()
                r.step = number
                snapshot = self._observe_saved_call(self._read(), resume_remove=True)
                # Already-dispatched entry can legitimately read maintenance=True.
                initial = number <= 2 or (number == 3 and not self._issued(operation(r, ENTER)))
                if number == 1 and r.plan.approval_errors():
                    raise Stop("blocked", "\n".join(r.plan.approval_errors()))
                self._recheck(snapshot, initial=initial)
                self._begin(number, snapshot)
                after, note = self._step(number, snapshot)
                self._finish(number, after, note)
                if number == stop_after and number < 11:
                    raise Stop("requested_stop", f"已读回完成第 {number} 步")
            r.step = 12
            raise Stop("awaiting_exit", "已完成退出前检查，请单独点击退出维护模式")
        return self._operate(work)

    def _read_removal_review(self):
        r = self.record
        snapshot = self.backend.read_removal_impact(r)
        self.record.last_read = snapshot
        host = self._check_site(snapshot)
        if (r.phase != "execute" or r.step != 5 or r.done(5) or r.plan.migration != ACCESS
                or removal_block_reason(r, host) != REMOVE_REVIEW_NOTE
                or dispatched_step_five(r) or self._pending_write()
                or self._issued(operation(r, REMOVE, side="old"))):
            raise Stop("blocked", "第 5 步状态已变化，当前读回不能作为人工移盘交接依据")
        _, old, group = r.plan.target()
        evidence = snapshot.evidence.get("disk_dependencies")
        objects = observed_disk_components(snapshot.observations.pop("component_payload", None), old.vsan_uuid)
        observation = {"host_id": host.id, "disk_name": old.name, "disk_uuid": old.vsan_uuid,
                       "group_id": group.id, "mode": r.plan.migration, "objects": objects,
                       "source": evidence.source if evidence else "未读到",
                       "reason": evidence.reason if evidence else "",
                       "inaccessible": snapshot.inaccessible, "degraded": snapshot.degraded}
        return {"read_at": snapshot.captured_at, "observation": observation}

    def _confirm_removal_review(self, approval):
        def work():
            r = self.record
            if r.status != "awaiting_remove_review" or r.removal_review is None:
                raise ValueError("当前无待确认的人工移盘交接")
            previous = r.removal_review["observation"]
            current = self._read_removal_review()
            r.removal_review = current
            if current["observation"] != previous:
                raise Stop("awaiting_remove_review", "目标盘读数已变化，请审核本次读回再确认")
            token = digest([r.id, r.plan.binding(), current["observation"]])
            confirmed = stamp(approval.model_copy(), r.operator, token)
            if (approval.party != "工程师" or not approval.by.strip() or not approval.note.strip()
                    or not confirmed.valid(token)):
                raise Stop("awaiting_remove_review", "请填写确认工程师和现场处置依据")
            r.removal_review = {**current, "approval": confirmed.model_dump(mode="json")}
            r.note("人工移盘复核交接", step=5, review=r.removal_review)
            raise Stop("removal_handoff", "已记录工程师和读回，等待人工处理第 5 步")
        return self._operate(work)

    def _swap_context(self):
        return digest([self.record.id, self.record.plan.binding(), "physical_swap"])

    def confirm_swap(self, approval: Approval):
        def work():
            r = self.record
            if r.phase != "execute" or not r.done(5) or r.done(6) or r.status in TERMINAL:
                raise ValueError("当前未进入现场换盘等待")
            r.step = 6
            current = self._read()
            host = self._recheck(current)
            if self.real and not old_absent(host, r.plan.target()[1], current):
                raise Stop("awaiting_swap", "当前库存还未证明旧盘消失")
            confirmed = stamp(approval.model_copy(), r.operator, self._swap_context())
            if not confirmed.valid(self._swap_context()):
                raise ValueError("请记录负责现场换盘的确认人")
            r.swap = confirmed
            r.status, r.message = "ready", "现场换盘确认已记录，请重新观察设备"
            r.note("人工确认实物换盘" if self.real else "人工确认构造物理换盘", approval=confirmed.model_dump(mode="json"))
        return self._operate(work)

    def confirm_new(self, name: str, approval: Approval, *, clear=False, nested=False, locate=False, reviewed=None):
        def work():
            r = self.record
            if r.phase != "execute" or not r.done(7) or r.done(8) or r.status in TERMINAL:
                raise ValueError("当前未进入新盘确认")
            prior = r.last_read.host(r.plan.host_id).disk(name) if r.last_read and r.last_read.host(r.plan.host_id) else None
            expected = reviewed or (new_review(prior) if prior else None)
            s = self._read()
            self._recheck(s)
            found = [d for hid, d in self.candidates(s) if hid == r.plan.host_id and d.name == name]
            if len(found) != 1:
                raise ValueError("不能唯一识别同一主机的新盘")
            disk = found[0]
            if new_review(disk) != expected:
                raise Stop("awaiting_new_disk", "候选身份、占用或分区已变化，请核对本次展示后重新确认")
            if any(line["operation"]["step"] == 8 and line["status"] in {"reserved", "sent", "verified"}
                   for line in r.calls) and (not r.new_disk or not disk.same_device(r.new_disk)):
                raise ValueError("新盘操作已开始，不能替换为另一设备")
            context = new_context(disk)
            confirmed = stamp(approval.model_copy(), r.operator, context)
            if not confirmed.valid(context):
                raise ValueError("请具名核对新盘对象")
            if locate and (disk.locator_supported is not True or disk.locator_on is not False):
                raise ValueError("新盘定位灯不可核实，请使用已确认的身份")
            r.new_disk, r.new_approval, r.locate_new = disk, confirmed, locate
            r.new_risks = {}
            if clear and disk.partitions:
                r.new_risks["DN-05"] = stamp(Approval(confirmed=True, party=confirmed.party, by=confirmed.by),
                                            r.operator, partition_context(disk))
            if nested:
                r.new_risks["DN-06"] = confirmed.model_copy()
            r.status, r.message = "ready", "新盘确认已记录，继续执行仍会逐项核查"
            r.note("具名核验新盘", disk=disk.identity(), approval=confirmed.model_dump(mode="json"),
                   partition_summary=[p.model_dump() for p in disk.partitions or []], clear_approved=clear)
        return self._operate(work)

    def reconfirm(self, approval: Approval):
        if self.record.status == "awaiting_remove_review":
            return self._confirm_removal_review(approval)

        def work():
            r = self.record
            if r.phase != "execute" or r.status != "reconfirm":
                raise ValueError("当前无待复核的迁移条件")
            reviewed = r.plan.estimate_context(r.last_read) if r.last_read else None
            s = self._read()
            host = self._check_site(s)
            maintained = host.maintenance is True
            comparison = migration_condition_review(r, s, host)
            rows = self._cluster_rows(s, host)
            if not maintained:
                rows.append(migration_check(s, host, r.plan.migration))
            if r.step == 4 and host.disk(r.plan.disk_name):
                rows.append(locator_check(host.disk(r.plan.disk_name)))
            failed = [row for row in rows if row.grade == "block"]
            if failed:
                raise Stop("reconfirm", "仍无法确认继续 · " + " / ".join(f"{row.code} {row.current}" for row in failed))
            context = r.plan.estimate_context(s)
            if context != reviewed:
                raise Stop("reconfirm", "读数又发生变化，请查看本次读回后再次确认")
            capacity_exception = maintained and bool(comparison["shortfalls"])
            if maintained:
                self._require_maintenance(host)
                if comparison["errors"]:
                    raise Stop("reconfirm", "容量确认仅接受已核实的维护条件。请核对以下阻断项")
            if capacity_exception:
                if comparison != r.condition_review:
                    raise Stop("reconfirm", "请先审核本次列出的容量差异，再具名确认")
                if self.real and (approval.party != "工程师" or not approval.by.strip() or not approval.note.strip()):
                    raise Stop("reconfirm", "请填写确认工程师和接受容量差异的依据")
            token = digest([r.id, comparison]) if capacity_exception else digest(context)
            confirmed = stamp(approval.model_copy(), r.operator, token)
            if not confirmed.valid(token):
                raise Stop("reconfirm", "请明确确认最新条件")
            if any(row.code == "DD-06" and row.grade == "confirm" for row in rows) and not confirmed.note.strip():
                raise Stop("reconfirm", "请填写现场核对目标盘的依据")
            r.conditions_approval = confirmed
            if capacity_exception:
                r.maintenance_capacity_review = MaintenanceCapacityReview(comparison=comparison, approval=confirmed)
                r.note("维护中确认容量差异", comparison=comparison, approval=confirmed.model_dump(mode="json"),
                       observed_at=s.captured_at, step=r.step)
            if not maintained:
                r.conditions, r.maintenance_capacity_review = context, None
            if self.real and not maintained:
                r.approved_estimate = host.estimates.get(r.plan.migration)
                resource = self.repo.load_resource_round(r.plan.id)
                if resource and resource.id != r.preflight_round and resource.state == "completed" and resource.scope == resource_scope(r.plan):
                    r.preflight_round = resource.id
                    r.calls.extend({**call, "round_id": resource.id} for call in resource.calls)
            r.updated_risks = {row.code: confirmed.model_copy(update={"context": r.plan.risk_context(row)})
                               for row in rows if row.grade == "confirm"}
            r.note("重新确认最新条件", conditions=context, approval=confirmed.model_dump(mode="json"))
            r.status, r.message = "paused", "最新条件已确认，请继续"
        return self._operate(work)

    def _accept(self):
        r = self.record
        r.step = 13
        s = self._read()
        self._begin(13, s)
        r.acceptance = self._final_check(s, in_maintenance=False)
        r.status, r.message = "completed", "换盘后验收完成" if self.real else "离线演练验收完成"
        self._finish(13, s)

    def exit_maintenance(self, approval: Approval):
        def work():
            r = self.record
            if r.status in TERMINAL:
                return
            if not r.done(11, phase=r.phase):
                raise ValueError("尚未通过退出前读回检查")
            if r.phase == "undo" and not r.maintenance_owned:
                raise ValueError("不退出进入本次流程前已有的维护状态")
            r.step = 12
            s = self._observe_saved_call(self._read())
            assert_plan_identity(r, s)
            if r.phase == "execute":
                self._recheck(s)
                if not self._issued(operation(r, EXIT)):
                    self._final_check(s, in_maintenance=True)
            elif not same_group(r, s, set(r.plan.target()[2].members)) or not s.sync or not s.sync.idle:
                raise ValueError("撤销尚未读回原组和完成同步")
            c = stamp(approval.model_copy(), r.operator, exit_context(r))
            if not c.valid(exit_context(r)):
                raise ValueError("退出维护需要单独具名确认")
            r.exit_approval, r.status = c, "running"
            r.note("单独确认退出维护", approval=c.model_dump(mode="json"), phase=r.phase)
            self._begin(12, s)
            after = self._send(EXIT)
            self._finish(12, after)
            if r.phase == "undo":
                r.status, r.message = "rolled_back", "原组已读回，撤销完成"
            else:
                self._accept()
        return self._operate(work)

    def undo_summary(self):
        r = self.record
        if r.swap.confirmed or (not self.real and self.backend.state.swapped) or r.done(6):
            return "现场换盘已开始，只能继续往前或按记录人工处理"
        if not r.done(3) or self._pending_write():
            return "等当前任务读回完成后才能选择撤销"
        if r.done(5) and r.plan.path_kind != "计划内更换":
            return "坏盘移出后不能自动加回，请人工处理"
        if r.status in TERMINAL:
            return "记录已结束"
        return ("把仍在主机上的旧盘加回原组并等待同步，" if r.done(5) else "") + (
            "关闭本次定位灯，另行确认退出维护" if r.maintenance_owned else "关闭本次定位灯，保留原有维护状态")

    def undo(self, approval: Approval):
        def work():
            r = self.record
            reason = self.undo_summary()
            if (r.status in TERMINAL or not r.done(3) or self._pending_write()
                    or r.swap.confirmed or (not self.real and self.backend.state.swapped) or r.done(6)
                    or (r.done(5) and r.plan.path_kind != "计划内更换")):
                raise ValueError(reason)
            s = self._observe_saved_call(self._read())
            host = assert_plan_identity(r, s)
            self._require_maintenance(host)
            _, old, group = r.plan.target()
            if old.state == "healthy":
                current = host.disk(old.name)
                if not current or current.present is not True or not current.same_device(old) or current.location != old.location:
                    raise PermissionError("旧盘已拔出或原身份、位置无法核实")
            token = digest([r.id, "undo", r.plan.binding()])
            confirmation = stamp(approval.model_copy(), r.operator, token)
            if r.phase != "undo" and not confirmation.valid(token):
                raise ValueError("撤销需要具名确认")
            r.phase, r.status = "undo", "running"
            if not r.undo_approval.valid(token):
                r.undo_approval = confirmation
            r.note("撤销方向锁定", approval=r.undo_approval.model_dump(mode="json"))
            self._save()
            if r.done(5) and not r.done(5, phase="undo"):
                r.step = 5
                self._begin(5, s)
                self._send(ADD, side="old")
                s = self._sync()
                self._finish(5, s, "原盘已加回，原成员和同步读回一致")
            if not r.done(11, phase="undo"):
                r.step = 11
                self._begin(11, s)
                s = self._lights_off()
                if not same_group(r, s, set(group.members)):
                    raise Stop("blocked", "撤销后的原组成员未核实")
                self._finish(11, s, "本次定位灯和原组读回完成")
            if r.maintenance_owned:
                r.step = 12
                raise Stop("awaiting_exit", "撤销已读回，请另行确认退出本次进入的维护模式")
            r.status, r.message = "rolled_back", "撤销完成，保留原有维护状态"
        return self._operate(work)

    def progress(self, current=None, *, unavailable=False):
        r = self.record
        s = current or r.last_read
        if s is None and not self.real:
            s = self.backend.state.snapshot
        available = not unavailable and s is not None and (r.status != "read_failed" or current is not None)
        host = s.host(r.plan.host_id) if available else None
        maintenance_mode, maintenance_mode_source = maintenance_mode_for(r, host)
        elapsed = (datetime.now(UTC) - datetime.fromisoformat(r.created_at)).total_seconds()
        repair = None
        if host and maintenance_mode == ACCESS and s.repair_delay_minutes is not None:
            recorded_start = next((row.get("server_completed_at") for row in r.calls if
                                   row.get("operation", {}).get("method") == ENTER and row.get("status") == "verified"), None)
            since = host.maintenance_since or recorded_start or (r.created_at if not self.real else None)
            measured = (datetime.now(UTC) - datetime.fromisoformat(since)).total_seconds() if since else None
            simulated = 0 if self.real else self.backend.state.simulated_seconds - self.backend.state.maintenance_clock
            used = max(0, measured, simulated) if measured is not None else None
            if used is not None:
                remaining = max(0, s.repair_delay_minutes * 60 - used)
                repair = {"elapsed_seconds": int(used), "remaining_seconds": int(remaining),
                          "rebuild_possible": remaining == 0, "rebuild_observed": bool(s.sync and s.sync.busy)}
        old = r.plan.target()[1]
        visible = host.disk(r.plan.disk_name) if host else None
        old_present = visible.present if visible else False if host and old and old_absent(host, old, s) else None
        attempted = [row for row in r.calls if row.get("operation", {}).get("phase") != "preflight"
                     and (row.get("dispatch_at") or row.get("status") in {"sent", "verified"})]
        task = next((row for row in reversed(attempted) if row.get("task_id")), {})
        actions = ("本次未做任何改动" if not attempted else
                   "已发出步骤 " + "、".join(map(str, sorted({row["operation"]["step"] for row in attempted}))) +
                   "。读回完成 " + ("、".join(map(str, sorted({row["operation"]["step"] for row in attempted
                                                            if row.get("status") == "verified"}))) or "无"))
        removal_lines = []
        if r.phase == "execute" and (r.step == 5 or r.done(5)):
            dispatched = next((row for row in reversed(r.calls)
                               if (row.get("dispatch_at") or row.get("receipt_at"))
                               and row.get("operation", {}).get("method") == REMOVE), None)
            if dispatched:
                action = dispatched["operation"]["parameters"]["maintenanceSpec"]["vsanMode"]["objectAction"]
                summary = f"第 5 步已发 {action}"
                if dispatched["status"] == "task_failed":
                    summary += f" · Task {dispatched.get('task_id') or '未读到'} 失败"
                elif action == REMOVE_ACTION:
                    summary += f" · {REMOVE_NOTE}"
                removal_lines.append(summary)
                retry = dispatched.get("retry_readback") or {}
                if retry.get("note"):
                    removal_lines.append(retry["note"])
                elif retry.get("source"):
                    removal_lines.append(f"原移盘失败已从{retry['source']}核实")
            if r.step == 5 and host and not removal_block_reason(r, host):
                legacy = legacy_remove_failure(r, operation(r, REMOVE, side="old"))
                if dispatched is None or dispatched is legacy:
                    removal_lines.append(f"第 5 步拟发 {REMOVE_ACTION} · {REMOVE_NOTE}")
        return {"step": r.step, "status": r.status, "phase": r.phase, "elapsed_seconds": int(elapsed), "repair": repair,
                "real": self.real, "actions": actions, "task_id": task.get("task_id"), "task_progress": task.get("task_progress"),
                "sync": s.sync.model_dump(mode="json") if available and s.sync else None,
                "maintenance": host.maintenance if host else None, "read_at": s.captured_at if available else None,
                "maintenance_mode": maintenance_mode, "maintenance_mode_source": maintenance_mode_source,
                "condition_review": describe_condition_review(r.condition_review),
                "removal_review": describe_removal_review(r.removal_review) if r.status in REMOVE_REVIEW_STATES else "",
                "removal_action": "\n".join(removal_lines) or None,
                "old_present": old_present,
                "candidates": [{"host_id": h, **d.identity(), "reviewed": new_review(d), "capacity": d.capacity,
                                "media": d.media, "slot": d.slot, "qualification": d.qualification,
                                "partition_format": d.partition_format,
                                "partitions": None if d.partitions is None else
                                [p.model_dump() for p in d.partitions]} for h, d in self.candidates(s)] if available else None}
