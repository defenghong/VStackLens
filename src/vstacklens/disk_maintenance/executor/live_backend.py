"""Real writes through one SDK invocation point after the shared gate."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import re

from pyVmomi import vim, vmodl
from vstacklens.vsan_expansion.model import clean
from vstacklens.vsan_expansion.readers.normalize import field, identifier

from ..model import Disk, MODES, now
from ..readers.guard import query
from ..readers.live import RESOURCE_INACTIVE, RESOURCE_RUNNING, RESOURCE_SOURCE, ReadError, resource_spec
from ..readers.normalize import partitions_for_disk, rows, scsi
from ..readers.tasks import TASK_STATES, TaskHistoryUnavailable, find_task_in_history, verify_no_recent_disk_tasks
from .gates import check_operation, recent_estimate, require_allowed, resource_host, resource_scope
from .operations import (
    ADD, CLEAR, ENTER, EXIT, HEALTH, LED_OFF, LED_ON, REMOVE, RESCAN, RESOURCE_CHECK,
    ExecutionError, assert_plan_identity, in_approved_maintenance, legacy_remove_failure, old_absent, record_maintenance_mode,
    remove_migration_rejection, same_group,
)

TASK_METHODS = {ENTER, LED_ON, REMOVE, ADD, LED_OFF, EXIT, RESOURCE_CHECK}
TASK_OBJECT_SOURCE = "Task 对象"
TASK_HISTORY_SOURCE = "任务历史"
SAVED_REJECTION_SOURCE = "保存的失败回执"
SAVED_REJECTION_NOTE = "原 Task 已被 vCenter 清理，按保存的失败回执和现场读回重试"
ALIASES = {
    ENTER: "EnterMaintenanceMode", LED_ON: "TurnDiskLocatorLedOn", REMOVE: "RemoveDisk",
    RESCAN: "RescanAllHba", CLEAR: "UpdateDiskPartitions", ADD: "InitializeDiskMappings",
    HEALTH: "QueryClusterHealthSummary", LED_OFF: "TurnDiskLocatorLedOff", EXIT: "ExitMaintenanceMode",
    RESOURCE_CHECK: "PerformResourceCheck",
}
OWNERS = {
    ENTER: vim.HostSystem, EXIT: vim.HostSystem, REMOVE: vim.host.VsanSystem,
    LED_ON: vim.host.StorageSystem, LED_OFF: vim.host.StorageSystem,
    RESCAN: vim.host.StorageSystem, CLEAR: vim.host.StorageSystem,
    ADD: vim.cluster.VsanVcDiskManagementSystem, HEALTH: vim.cluster.VsanVcClusterHealthSystem,
    RESOURCE_CHECK: vim.vsan.VsanResourceCheckSystem,
}


def _fault(exc, secrets):
    inner = field(exc, "fault") or exc
    message = field(exc, "localizedMessage") or field(inner, "msg") or str(inner)
    return clean(f"{type(inner).__name__} · {message}", secrets)


def _after(stamp, minimum):
    if not stamp or not minimum:
        return False
    try:
        return datetime.fromisoformat(stamp) >= datetime.fromisoformat(minimum)
    except (TypeError, ValueError):
        return False


def _reserved(calls, op):
    items = [row for row in calls if row.get("key") == op.key and row.get("status") == "reserved"]
    if len(items) != 1:
        raise PermissionError("没有唯一的本次预备调用项")
    return items[0]


class LiveWriteBackend:
    real = True

    def __init__(self, repo, reader, plan, *, task_factory=None):
        if plan.baseline.origin != "live" or reader.address != plan.baseline.environment[0]:
            raise PermissionError("真实后端需要显式只读方案及同一 vCenter 地址")
        require_allowed(plan.baseline, repo.allowed_vcenters)
        self.repo, self.reader, self.plan = repo, reader, plan
        self.task_factory = task_factory or (lambda si, key: vim.Task(key, si._stub))
        self.last_read = None

    @contextmanager
    def _scope(self, *, estimates=False, run=None):
        plan = self.plan
        require_allowed(plan.baseline, self.repo.allowed_vcenters)
        with self.reader.scoped(plan.baseline.cluster_id, expected=plan.baseline.environment,
                                target=(plan.host_id, plan.disk_name)) as scope:
            self.last_read = scope.snapshot
            if run is not None:
                record_maintenance_mode(run, scope.snapshot)
            if estimates:
                self._attach_estimates(scope, run)
            yield scope

    def _attach_estimates(self, scope, run):
        host = scope.snapshot.host(self.plan.host_id)
        base = self.plan.target()[0]
        if not host or not base or not host.vsan_node_uuid or host.vsan_node_uuid != base.vsan_node_uuid:
            return
        entering = any(row.get("status") in {"dispatching", "sent", "returned", "verified"}
                       and row.get("operation", {}).get("method") == ENTER for row in run.calls) if run else False
        if run and (run.done(3) or entering):
            host.estimates = {key: value.model_copy(deep=True) for key, value in base.estimates.items()}
            if run.approved_estimate is not None:
                host.estimates[run.plan.migration] = run.approved_estimate.model_copy(deep=True)
            return
        if self.plan.baseline.vsan_node_issue or scope.snapshot.vsan_node_issue:
            return
        cached = self.repo.load_resource_round(self.plan.id)
        if cached and cached.state == "completed" and cached.scope == resource_scope(self.plan):
            estimates = cached.estimates
            if all(recent_estimate(estimates.get(mode)) for mode in MODES):
                host.estimates = estimates
                return
        for mode in MODES:
            try:
                status = scope.resource_status(host.vsan_node_uuid, mode)
                host.estimates[mode] = self.reader._estimate(status, RESOURCE_SOURCE)
            except Exception:
                continue

    def read(self, run=None):
        with self._scope(estimates=True, run=run) as scope:
            return scope.snapshot

    def read_removal_impact(self, run):
        with self._scope(estimates=True, run=run) as scope:
            snapshot = scope.snapshot
            host = assert_plan_identity(run, snapshot)
            _, old, group = run.plan.target()
            if not in_approved_maintenance(run, host) or not same_group(run, snapshot, set(group.members)):
                raise PermissionError("读取移盘影响前，原组或本次维护状态已变化")
            disk = host.disk(old.name)
            snapshot.dependencies = [row for row in snapshot.dependencies if row.disk_uuid != disk.vsan_uuid]
            self.reader._disk_dependency(scope, host, disk, probe=True)
            return snapshot

    def lit(self, run, snapshot):
        host = snapshot.host(run.plan.host_id)
        if not host:
            return []
        relevant = set()
        for row in run.calls:
            op = row.get("operation", {})
            if row.get("status") != "verified":
                continue
            name = op.get("target", {}).get("disk", {}).get("name")
            if op.get("method") == LED_ON and name:
                if (disk := host.disk(name)) is not None and disk.present is True:
                    relevant.add(name)
            elif op.get("method") == LED_OFF:
                relevant.discard(name)
        return sorted(relevant)

    def _check_scope_operation(self, scope, op, run, registry):
        snapshot = scope.snapshot
        host = snapshot.host(run.plan.host_id)
        _, old, _ = run.plan.target()
        swapped = bool(host and run.done(6) and old_absent(host, old, snapshot))
        check_operation(op, run, registry, snapshot, lit=self.lit(run, snapshot), swapped=swapped,
                        health_retests=sum(row.get("dispatch_at") is not None and
                            row.get("operation", {}).get("method") == HEALTH for row in run.calls))
        return host

    def apply(self, op, run, allowed_vcenters, *, save, checkpoint):
        entry = _reserved(run.calls, op)
        retry = op.method == REMOVE and bool(entry.get("retry_of"))
        if retry:
            with self._scope(estimates=True, run=run) as prior_scope:
                self._check_scope_operation(prior_scope, op, run, allowed_vcenters)
                self._verify_remove_rejection(prior_scope, op, run, entry)
        # For a retry, refresh membership again after the failed Task readback.
        with self._scope(estimates=True, run=run) as scope:
            host = self._check_scope_operation(scope, op, run, allowed_vcenters)
            plan_host, _, _ = run.plan.target()
            native_host = scope.host(plan_host.id)
            target, arguments = self._arguments(scope, native_host, op)
            self._check_scope_operation(scope, op, run, self.repo.allowed_vcenters)
            if retry:
                entry["retry_readback"].update(snapshot_at=scope.snapshot.captured_at, host_maintenance=True,
                                               original_group=op.target["group_id"], old_disk_in_group=True)
            try:
                self._dispatch(scope, native_host, host, op, target, arguments, entry,
                               save=save, checkpoint=checkpoint)
            except PermissionError:
                if op.method != ENTER and host.maintenance is False:
                    run.maintenance_lost = True
                    save()
                raise

    @staticmethod
    def _matches_native(raw, expected, *, present):
        if not isinstance(raw, vim.host.ScsiDisk):
            return False
        disk = scsi(raw, present=present)
        return (disk.same_device(expected)
                and all(getattr(expected, key) == getattr(disk, key) for key in ("capacity", "media", "path"))
                and (expected.location or []) == (disk.location or [])
                and (expected.vsan_uuid is None or disk.vsan_uuid == expected.vsan_uuid))

    def _native_disk(self, scope, host, expected, *, mapped=False):
        expected = Disk.model_validate(expected)
        candidates = [d for d in rows(field(host, "config.storageDevice.scsiLun")) or []
                      if field(d, "canonicalName") == expected.name]
        if len(candidates) == 1 and self._matches_native(candidates[0], expected, present=True):
            return candidates[0]
        if mapped:
            baseline_host, _, original = self.plan.target()
            cache_uuid = baseline_host.disk(original.cache).vsan_uuid
            maps = query(scope.mos.get("disk"), "QueryDiskMappings", host=host)
            groups = [field(row, "mapping") for row in rows(maps) or []
                      if cache_uuid and field(row, "mapping.ssd.vsanDiskInfo.vsanUuid") == cache_uuid
                      and field(row, "mapping.ssd.canonicalName") == original.cache]
            if len(groups) == 1:
                members = [field(groups[0], "ssd"), *(rows(field(groups[0], "nonSsd")) or [])]
                matching = [d for d in members if self._matches_native(d, expected, present=False)]
                if len(matching) == 1 and not candidates:
                    return matching[0]
                if len(matching) == 1 and len(candidates) == 1:
                    base = scsi(candidates[0], present=True)
                    if (base.same_device(expected) and base.same_device(scsi(matching[0], present=False))
                            and all(getattr(base, key) == getattr(expected, key) for key in ("capacity", "media", "location", "path"))):
                        return matching[0]
        raise PermissionError("本次只读库存没有唯一匹配的 SDK 盘对象。消失盘替代接口默认关闭，需要先由 Claude 核实")

    @staticmethod
    def _maintenance_spec(action):
        return vim.host.MaintenanceSpec(vsanMode=vim.vsan.host.DecommissionMode(objectAction=action))

    def _arguments(self, scope, host, op):
        params = op.parameters
        method = op.method
        storage = field(host, "configManager.storageSystem")
        if method == ENTER:
            return host, dict(timeout=params["timeout"], evacuatePoweredOffVms=params["evacuatePoweredOffVms"],
                              maintenanceSpec=self._maintenance_spec(params["maintenanceSpec"]["vsanMode"]["objectAction"]))
        if method == REMOVE:
            return field(host, "configManager.vsanSystem"), dict(
                disk=[self._native_disk(scope, host, params["disk"][0], mapped=True)],
                maintenanceSpec=self._maintenance_spec(params["maintenanceSpec"]["vsanMode"]["objectAction"]),
                timeout=params["timeout"])
        if method in {LED_ON, LED_OFF}:
            expected = op.target["disk"]
            if method == LED_OFF and op.phase == "undo" and op.side == "old":
                # The original SCSI UUID remains the address of the LED after
                # the old medium was re-claimed into its verified original group.
                current = scope.snapshot.host(op.target["host_id"]).disk(expected["name"])
                expected = {**expected, "vsan_uuid": current.vsan_uuid}
            self._native_disk(scope, host, expected)
            return storage, {"scsiDiskUuids": list(params["scsiDiskUuids"])}
        if method == RESCAN:
            return storage, {}
        if method == CLEAR:
            disk = self._native_disk(scope, host, op.target["disk"])
            if field(disk, "devicePath") != params["devicePath"]:
                raise PermissionError("新盘原生设备路径已变化")
            current = scope.snapshot.host(op.target["host_id"]).disk(op.target["disk"]["name"])
            native_table = query(storage, "RetrieveDiskPartitionInfo", devicePath=[params["devicePath"]])
            if partitions_for_disk(rows(native_table), current) != (current.partitions, current.partition_format):
                raise PermissionError("分区清理前的新盘实际分区表与核验内容不一致")
            return storage, dict(devicePath=params["devicePath"], spec=vim.host.DiskPartitionInfo.Specification(
                partitionFormat=params["spec"]["partitionFormat"], partition=[]))
        if method == ADD:
            spec = params["spec"]
            cache = self._native_disk(scope, host, spec["cacheDisks"][0], mapped=True)
            expected = spec["capacityDisks"][0]
            if op.phase == "undo":
                # The shared gate already verified an unclaimed, physically
                # unchanged old disk after the original Remove succeeded.
                expected = {**expected, "vsan_uuid": None}
            capacity = self._native_disk(scope, host, expected)
            return scope.mos.get("disk"), dict(spec=vim.vsan.host.DiskMappingCreationSpec(
                host=host, cacheDisks=[cache], capacityDisks=[capacity], creationType=spec["creationType"]))
        if method == HEALTH:
            return scope.mos.get("health"), dict(cluster=scope.cluster, fetchFromCache=False, includeObjUuids=True)
        if method == EXIT:
            return host, {"timeout": params["timeout"]}
        if method == RESOURCE_CHECK:
            return scope.mos.get("estimate"), dict(cluster=scope.cluster, resourceCheckSpec=resource_spec(
                op.target["vsan_node_uuid"], params["mode"]))
        raise PermissionError("不在本批正式白名单内")

    def _dispatch(self, scope, native_host, host, op, target, arguments, entry, *, save, checkpoint):
        """Only native mutation call in the package, including user preflight."""
        alias = ALIASES[op.method]
        if not isinstance(target, OWNERS[op.method]):
            raise PermissionError("原生方法所有者类型与只读会话不符")
        info = type(target)._GetMethodInfo(alias)
        if (info.wsdlName != op.method.rsplit(".", 1)[-1]
                or (op.method in TASK_METHODS) != (isinstance(info.result, type) and issubclass(info.result, vim.Task))):
            raise PermissionError("原生 SDK 方法名或返回类型与白名单不符")
        checkpoint()
        entry.update(status="dispatching", dispatch_at=now())
        save()
        try:
            if identifier(native_host) != host.id or field(native_host, "hardware.systemInfo.uuid") != host.uuid:
                raise PermissionError("发出前主机身份重新读取不符")
            previous_mm = host.maintenance
            runtime = field(native_host, "runtime")
            current_mm = field(runtime, "inMaintenanceMode")
            host.connected = field(runtime, "connectionState") == "connected" if runtime else None
            host.maintenance = current_mm if type(current_mm) is bool else None
            if host.connected is not True or type(current_mm) is not bool or current_mm is not previous_mm:
                raise PermissionError("发出前主机维护状态发生变化")
            if op.method == RESOURCE_CHECK:
                status = scope.resource_status()
                if field(status, "status") in RESOURCE_RUNNING or field(status, "task") or field(status, "parentTask"):
                    raise ExecutionError("external_check", "集群已有资源检查")
                if field(status, "status") not in RESOURCE_INACTIVE:
                    raise ReadError("资源检查占用状态未读到")
        except Exception as exc:
            entry.pop("dispatch_at", None)
            entry.update(status="reserved" if isinstance(exc, ExecutionError) and exc.status == "external_check" else "rejected",
                         error=_fault(exc, scope.secrets))
            save()
            if isinstance(exc, (PermissionError, ExecutionError)):
                raise
            raise ReadError(entry["error"]) from None
        try:
            response = getattr(target, alias)(**arguments)
            if op.method in TASK_METHODS:
                key = identifier(response)
                if not isinstance(response, vim.Task) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", key):
                    raise ExecutionError("uncertain", "返回的 Task 标识无法核实")
                entry.update(status="sent", task_id=key, receipt_at=now())
            elif op.method == HEALTH:
                if not isinstance(response, vim.cluster.VsanClusterHealthSummary):
                    raise ExecutionError("uncertain", "实时健康响应类型无法核实")
                ts = field(response, "timestamp")
                entry.update(status="returned", receipt_at=now(),
                             health_result=dict(color=field(response, "overallHealth"),
                                                generated_at=ts.isoformat() if isinstance(ts, datetime) else None))
            elif response is not None:
                raise ExecutionError("uncertain", "同步方法响应与 SDK 返回契约不符")
            else:
                entry.update(status="returned", receipt_at=now())
        except Exception as exc:
            entry["error"] = _fault(exc, scope.secrets)
            # Any exception after dispatch can still have changed the site.
            entry["status"] = "uncertain"
            save()
            raise ExecutionError("uncertain", "无法确认上一步是否已执行。已记录调用与错误，请读回现场") from None
        save()  # The Task identity is durable before the first info read.

    def _task_info(self, scope, op, entry):
        key = entry.get("task_id")
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", key):
            raise ValueError("任务编号未保存或格式不正确")
        source = TASK_OBJECT_SOURCE
        try:
            info = self.task_factory(scope.service, key).info
        except vmodl.fault.ManagedObjectNotFound as exc:
            missing = field(exc, "obj")
            if missing is not None and (not isinstance(missing, vim.Task) or identifier(missing) != key):
                raise ValueError("对象不存在的回执指向其他对象") from None
            source = TASK_HISTORY_SOURCE
            host = scope.host(op.target["host_id"])
            if field(host, "hardware.systemInfo.uuid") != op.target["host_uuid"]:
                raise ValueError("任务历史查询主机硬件 UUID 不符") from None
            try:
                info = find_task_in_history(scope.task_manager, host, key, entry.get("dispatch_at"))
            except TaskHistoryUnavailable as unavailable:
                return None, {"task_id": key, "source": source, "at": now(), "history_status": "unavailable",
                              "history_summary": _fault(unavailable.__cause__ or unavailable, scope.secrets)}
            if info is None:
                return None, {"task_id": key, "source": source, "at": now(), "history_status": "not_found",
                              "history_summary": "任务历史未找到同一 Task key"}
        if field(info, "key") != key:
            raise ValueError("Task 回读标识不符")
        entity_ref = field(info, "entity")
        entity = identifier(entity_ref)
        if source == TASK_HISTORY_SOURCE and (not isinstance(entity_ref, vim.HostSystem) or entity != op.target["host_id"]):
            raise ValueError(f"任务历史中的原 Task 目标主机未核实 · 回执实体 {entity or '未读到'}")
        if entity and entity not in {op.target["host_id"], op.target["cluster_id"]}:
            raise ValueError("Task 目标超出本次主机／集群")
        state = field(info, "state")
        if state not in TASK_STATES:
            raise ValueError("Task 状态未能判定")
        result = {"task_id": key, "source": source, "at": now(), "state": state, "entity": entity or None}
        if state == "error":
            result["error"] = _fault(field(info, "error"), scope.secrets)
        return info, result

    def _verify_remove_rejection(self, scope, op, run, entry):
        old = legacy_remove_failure(run, op)
        if old is None or entry["retry_of"] != old["task_id"]:
            raise PermissionError("第 5 步重试未绑定原移盘拒绝任务")
        try:
            info, result = self._task_info(scope, op, old)
        except Exception as exc:
            reason = _fault(exc, scope.secrets)
            raise ReadError("原移盘 Task 未能读回，暂不能重试 · " + reason) from None
        if info is None:
            # The shared gate has checked the exact saved failure, owned
            # maintenance, original disk identity and sole dispatched attempt.
            result.update(source=SAVED_REJECTION_SOURCE, state="error", error=old["error"], note=SAVED_REJECTION_NOTE)
        else:
            if result["state"] in {"queued", "running"}:
                raise PermissionError(f"原移盘 Task 尚未结束，暂不能重试 · {result['source']} {result['state']}")
            if result["state"] != "error" or not remove_migration_rejection(result.get("error")):
                detail = result.get("error") or result["state"]
                raise PermissionError(f"原移盘 Task 回执不符 · {result['source']} {detail}")
        if result["source"] != TASK_OBJECT_SOURCE:
            host = scope.host(op.target["host_id"])
            try:
                count = verify_no_recent_disk_tasks(host)
            except PermissionError as exc:
                raise PermissionError(clean(str(exc), scope.secrets)) from None
            except Exception as exc:
                reason = _fault(exc, scope.secrets)
                raise ReadError("目标主机近期 Task 未能核实，暂不能重试 · " + reason) from None
            result["recent_task"] = {"source": "HostSystem.recentTask", "at": now(), "checked": count}
        entry["retry_readback"] = result

    def poll_task(self, op, entry, *, run=None):
        with self._scope(estimates=run is not None, run=run) as scope:
            try:
                info, result = self._task_info(scope, op, entry)
                entry["task_readback"] = result
                if info is None:
                    entry["error"] = result["history_summary"]
                    raise ExecutionError("uncertain", "无法确认上一步是否已执行。Task 对象已清理，"
                                         + result["history_summary"])
                state = result["state"]
                progress = field(info, "progress")
                entry.update(task_state=state, task_progress=progress if type(progress) is int and 0 <= progress <= 100 else None)
                if state == "error":
                    entry.update(status="task_failed", error=result["error"])
                    raise ExecutionError("failed", "vCenter Task 失败，已保留原始错误和现场")
                if state == "success":
                    self._task_result(op, entry, field(info, "result"), scope.secrets)
                    completed = field(info, "completeTime")
                    entry.update(status="returned", task_completed_at=now(),
                                 server_completed_at=completed.isoformat() if isinstance(completed, datetime)
                                 and completed.tzinfo is not None else None)
                return state, scope.snapshot
            except ExecutionError:
                raise
            except Exception as exc:
                entry["error"] = _fault(exc, scope.secrets)
                raise ExecutionError("uncertain", "无法确认上一步是否已执行。Task 未能读回") from None

    @staticmethod
    def _task_result(op, entry, value, secrets):
        if op.method in {LED_ON, LED_OFF} and not isinstance(value, (list, tuple)):
            entry["status"] = "uncertain"
            raise ExecutionError("uncertain", "定位灯 Task 缺少明确的逐盘失败清单")
        if op.method in {LED_ON, LED_OFF, REMOVE, ADD}:
            results = rows(value) or []
            faults = [field(row, "fault") or field(row, "error") for row in results]
            if op.method == ADD:
                faults.extend(field(item, "error") for row in results for item in rows(field(row, "diskResult")) or [])
            if any(faults):
                entry.update(status="task_failed", error=" / ".join(_fault(f, secrets) for f in faults if f))
                raise ExecutionError("failed", "Task 已返回逐盘故障，保留现场")
            if op.method in {LED_ON, LED_OFF}:
                if results:
                    entry["status"] = "uncertain"
                    raise ExecutionError("uncertain", "定位灯逐盘返回不能核实")
                entry["led_no_failed_disk"] = True

    def verified(self, op, run, snapshot, entry):
        host = snapshot.host(run.plan.host_id)
        if not host:
            return False
        _, old, original = run.plan.target()
        disk = host.disk(op.target.get("disk", {}).get("name"))
        remaining = set(original.members) - {old.name}
        if op.method == ENTER:
            # The call's exact spec and the live bit are recorded separately.
            # Its requested mode is attributed only once the step is verified.
            return (entry.get("task_state") == "success" and host.maintenance is True
                    and (host.maintenance_mode is None or host.maintenance_mode == run.plan.migration)
                    and snapshot.sync is not None and snapshot.sync.idle)
        if op.method == EXIT:
            return entry.get("task_state") == "success" and host.maintenance is False
        if not in_approved_maintenance(run, host):
            return False
        if op.method == REMOVE:
            return same_group(run, snapshot, remaining) and (disk is None or disk.group_id is None)
        if op.method == ADD and disk:
            return same_group(run, snapshot, remaining | {disk.name}) and bool(disk.vsan_uuid)
        if op.method == CLEAR:
            return (disk is not None and disk.same_device(run.new_disk)
                    and disk.partitions == [] and disk.eligible is True)
        if op.method == RESCAN:
            info = snapshot.evidence.get(f"host.{host.id}.inventory")
            return info is not None and info.state == "read" and old_absent(host, old, snapshot)
        if op.method in {LED_ON, LED_OFF}:
            return bool(disk and entry.get("led_no_failed_disk") and disk.present is True
                        and (disk.locator_on is None or disk.locator_on is (op.method == LED_ON)))
        if op.method == HEALTH:
            health = snapshot.evidence.get("health")
            got = entry.get("health_result", {})
            return (got.get("color") == "green" and snapshot.health_color == "green"
                    and health is not None and _after(health.generated_at, got.get("generated_at")))
        return False

    def resource_status(self, mode=None):
        with self._scope() as scope:
            host = resource_host(self.plan, scope.snapshot)
            if mode:
                return self.reader._estimate(scope.resource_status(host.vsan_node_uuid, mode), RESOURCE_SOURCE)
            status = scope.resource_status()
            raw = field(status, "status")
            if raw in RESOURCE_RUNNING or field(status, "task") or field(status, "parentTask"):
                return "running"
            if raw in RESOURCE_INACTIVE:
                return "idle"
            raise ReadError("无法判断集群上是否另有资源检查在运行")

    def apply_resource(self, op, round_, *, save, checkpoint):
        with self._scope() as scope:
            host = scope.snapshot.host(round_.plan.host_id)
            check_operation(op, round_, self.repo.allowed_vcenters, scope.snapshot)
            native_host = scope.host(host.id)
            target, arguments = self._arguments(scope, native_host, op)
            status = scope.resource_status()
            if field(status, "status") in RESOURCE_RUNNING or field(status, "task") or field(status, "parentTask"):
                raise ExecutionError("external_check", "集群已有资源检查，请等待。不会再发")
            if field(status, "status") not in RESOURCE_INACTIVE:
                raise ReadError("资源检查占用状态未读到")
            self._dispatch(scope, native_host, host, op, target, arguments, _reserved(round_.calls, op),
                           save=save, checkpoint=checkpoint)
