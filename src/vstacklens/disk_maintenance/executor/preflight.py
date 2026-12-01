"""An explicitly requested, durable pair of vSAN resource checks."""
from __future__ import annotations

from datetime import datetime, timedelta
from threading import Event
from uuid import uuid4

from pydantic import Field

from ..model import Approval, Data, Estimate, MODES, now
from ..planning import Plan
from ..planning.plan import stamp
from ..readers.live import ReadError
from .gates import live_cluster_lock, recent_estimate, resource_host, resource_operation, resource_scope
from .operations import ExecutionError


class ResourceRound(Data):
    id: str = Field(default_factory=lambda: uuid4().hex)
    plan: Plan
    scope: str
    approval: Approval
    reason: str = ""
    started_at: str = Field(default_factory=now)
    finished_at: str | None = None
    state: str = "open"
    message: str = ""
    calls: list[dict] = Field(default_factory=list)
    estimates: dict[str, Estimate] = Field(default_factory=dict)


def _fresh_for_call(estimate, entry):
    if not recent_estimate(estimate):
        return False
    stamp = datetime.fromisoformat(estimate.generated_at)
    sent = datetime.fromisoformat(entry["dispatch_at"])
    previous = entry.get("previous_generated_at")
    return stamp >= sent - timedelta(seconds=5) and (previous is None or stamp > datetime.fromisoformat(previous))


def run_preflight(backend, approval: Approval, *, reason="", resume=False, pause=None, update=None, interval=2.0):
    repo, plan = backend.repo, backend.plan
    decision = resource_scope(plan)
    confirm = stamp(approval.model_copy(), repo.operator, decision)
    if not confirm.valid(decision):
        raise PermissionError("主动资源检查需要明确具名请求")
    pause = pause or Event()

    def checkpoint():
        if pause.is_set():
            raise ExecutionError("paused", "资源检查已暂停观察。使用续读核对原 Task")

    def wait():
        if interval:
            pause.wait(interval)
        checkpoint()

    with repo.lock(live_cluster_lock(plan)), repo.lock(plan.id):
        history = repo.resource_history(plan.id)
        previous = history[-1] if history else None
        if previous and previous.scope != decision:
            raise PermissionError("同一方案编号的资源检查目标发生变化，请重新选定方案")
        if resume:
            if not previous or previous.state in {"completed", "external_results", "failed", "uncertain"}:
                raise PermissionError("没有可续读的同一轮资源检查")
            current = previous
        else:
            if previous and previous.state in {"open", "paused", "read_failed", "uncertain", "external_paused"}:
                raise PermissionError("上一轮尚无确定结果。先续读已知 Task 或由工程师核实现场")
            if previous and not reason.strip():
                raise PermissionError("再次明确运行资源检查时需要填写原因")
            current = ResourceRound(plan=plan, scope=decision, approval=confirm, reason=reason.strip())
            history.append(current)

        def save():
            repo.save_resource_history(plan.id, history)
            if update:
                update(current)

        save()
        try:
            fresh = backend.read()
            host = resource_host(plan, fresh)
            if host.maintenance is not False:
                raise PermissionError("主机已在维护或状态未知，不能运行主动预检")
            if current.state == "external_paused":
                raise ExecutionError("external_check", "继续观察已在运行的资源检查")
            for mode in MODES:
                checkpoint()
                if mode in current.estimates:
                    continue
                op = resource_operation(plan, mode)
                entry = next((row for row in current.calls if row["key"] == op.key), None)
                if entry is not None and entry["operation"] != op.model_dump(mode="json"):
                    raise ExecutionError("uncertain", "保存的预检范围已变化")
                if entry is None or entry["status"] == "reserved":
                    if backend.resource_status() == "running":
                        raise ExecutionError("external_check", "集群已有资源检查")
                    if entry is None:
                        previous_estimate = backend.resource_status(mode)
                        entry = dict(key=op.key, status="reserved", operation=op.model_dump(mode="json"),
                                     category="预检（不改配置）", previous_generated_at=previous_estimate.generated_at,
                                     started_at=now())
                        current.calls.append(entry)
                        save()
                    backend.apply_resource(op, current, save=save, checkpoint=checkpoint)
                while entry["status"] == "sent":
                    checkpoint()
                    backend.poll_task(op, entry)
                    save()
                    if entry["status"] == "sent":
                        wait()
                if entry["status"] != "returned":
                    raise ExecutionError("uncertain", "无法确认资源检查是否已执行")
                # A Task acknowledgement alone does not make an old estimate current.
                for _ in range(6):
                    estimate = backend.resource_status(mode)
                    if _fresh_for_call(estimate, entry):
                        current.estimates[mode] = estimate
                        entry.update(status="verified", ended_at=now())
                        save()
                        break
                    wait()
                else:
                    raise ExecutionError("read_failed", "Task 已回执，但本轮的对应预估尚未读到")
            current.state, current.message = "completed", "两种迁移方式的预估已读回"
            current.finished_at = now()
        except ExecutionError as exc:
            if exc.status == "external_check":
                current.message = "集群已有资源检查。等结束后读取既有结果，本次不再发出"
                current.state = "external_paused"
                save()
                try:
                    while backend.resource_status() == "running":
                        wait()
                    for mode in MODES:
                        current.estimates.setdefault(mode, backend.resource_status(mode))
                    current.state = "external_results"
                    current.finished_at = now()
                except (ExecutionError, ReadError, OSError):
                    pass
            else:
                current.state, current.message = exc.status, str(exc)
        except (PermissionError, ValueError, ReadError, OSError) as exc:
            current.state, current.message = "read_failed", str(exc)
        save()
        return current


def with_estimates(plan, result):
    if result.state not in {"completed", "external_results"}:
        return plan
    updated = plan.model_copy(deep=True)
    updated.baseline.host(updated.host_id).estimates = result.estimates
    updated.migration_approval = Approval()
    updated.risks.pop("DC-11", None)
    return updated
