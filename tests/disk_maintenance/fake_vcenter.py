"""PyVmomi managed objects and Task replies backed by in-process fixture state."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime
import json
from types import SimpleNamespace as NS

from pyVmomi import vim, vmodl

from vstacklens.disk_maintenance.executor.scenarios import HOST, OLD, fixture, replacement_devices
from vstacklens.disk_maintenance.model import MODES, Evidence, Sync, now
from vstacklens.disk_maintenance.readers.live import LiveReader, ReadError, ReadScope, RESOURCE_SOURCE

ADDRESS = "batch2-vcenter.invalid"
INSTANCE = "58b3af4c-835d-4add-a0d4-51b0766bdb90"
SECRET = "constructed-vcenter-password"


class FakeVCenter:
    def __init__(self, scenario="S-01"):
        self.snapshot = fixture(scenario)
        self.snapshot.origin = "live"
        self.snapshot.address = ADDRESS
        self.snapshot.instance_uuid = INSTANCE
        self.address = ADDRESS
        self.host_id = HOST
        self.scenario = scenario
        self.vc_host = vim.HostSystem(HOST, self)
        self.cluster = vim.ClusterComputeResource(self.snapshot.cluster_id, self)
        self.service = vim.ServiceInstance("ServiceInstance", self)
        self.task_manager = vim.TaskManager("TaskManager", self)
        self.mos = dict(disk=vim.cluster.VsanVcDiskManagementSystem("disk-vc", self),
                        health=vim.cluster.VsanVcClusterHealthSystem("health-vc", self),
                        estimate=vim.vsan.VsanResourceCheckSystem("resource-vc", self))
        self.calls = []
        self.tasks = {}
        self.get_info = []
        self.expired_tasks = set()
        self.history = []
        self.history_filters = []
        self.history_read_error = None
        self.history_destroy_error = None
        self.collectors = {}
        self.destroy_attempts = []
        self.destroyed_collectors = []
        self.recent_task_ids = []
        self.recent_task_info = {}
        self.before_poll = None
        self.task_fault = None
        self.drop_request = None
        self.busy_reads = 0
        self.hide_old_map = False
        self.estimates = {}
        self.node_uuid = self.snapshot.host(HOST).vsan_node_uuid
        self.maintenance_reads = []
        self.component_reads = []
        self.component_payload = None
        for mode in MODES:
            self._refresh_estimate(mode)

    def _refresh_estimate(self, mode):
        base = self.snapshot.host(HOST).estimates[mode]
        used = self.snapshot.capacity_total - base.free_after
        self.estimates[mode] = vim.vsan.ResourceCheckStatus(status="resourceCheckCompleted",
            result=vim.vsan.ResourceCheckResult(timestamp=datetime.now(UTC), status="green",
              dataToMove=base.bytes_to_move, inaccessibleObjects=[], nonCompliantObjects=base.degraded,
              postOperationCapacity=self.snapshot.capacity_total, postOperationUsedCapacity=used,
              capacityThreshold=vim.vsan.VsanHealthThreshold(enabled=True, yellowValue=90)))

    def plan_snapshot(self):
        snap = self.observed()
        snap.host(HOST).estimates = {mode: LiveReader._estimate(v, RESOURCE_SOURCE) for mode, v in self.estimates.items()}
        return snap

    def observed(self):
        data = self.snapshot.model_copy(deep=True)
        data.captured_at = now()
        data.evidence.setdefault(f"host.{HOST}.inventory", Evidence(source="构造 SDK 设备清单"))
        return data

    @contextmanager
    def scoped(self, cluster_id, *, expected=None, target=None):
        s = self.observed()
        if cluster_id != s.cluster_id or expected and tuple(expected) != s.environment:
            raise ReadError("会话范围不一致")
        yield ReadScope(self.service, self.cluster, [self.vc_host], self.mos, s, (SECRET, "admin-fixture"),
                        task_manager=self.task_manager)

    _estimate = staticmethod(LiveReader._estimate)
    _disk_dependency = LiveReader._disk_dependency

    @staticmethod
    def _native(d):
        return vim.host.ScsiDisk(canonicalName=d.name, uuid=d.device_uuid, serialNumber=d.serial, lunType="disk",
            capacity=vim.host.DiskDimensions.Lba(block=d.capacity // 512, blockSize=512),
            devicePath=d.path, operationalState=d.operational or [], ssd=d.media == "ssd",
            physicalLocation=d.location or [],
            vsanDiskInfo=vim.vsan.host.VsanDiskInfo(vsanUuid=d.vsan_uuid) if d.vsan_uuid else None)

    def InvokeAccessor(self, mo, info):
        name = info.name
        if isinstance(mo, vim.Task) and name == "info":
            self.get_info.append(mo._moId)
            if self.before_poll:
                self.before_poll(mo._moId)
            if mo._moId in self.expired_tasks:
                raise vmodl.fault.ManagedObjectNotFound(obj=mo, msg="The task object has already been deleted")
            if mo._moId in self.recent_task_info:
                return self.recent_task_info[mo._moId]
            return self._task_info(mo._moId)
        if isinstance(mo, vim.HostSystem):
            host = self.snapshot.host(self.host_id)
            if name == "hardware":
                return NS(systemInfo=NS(uuid=host.uuid))
            if name == "runtime":
                self.maintenance_reads.append(host.maintenance)
                return NS(inMaintenanceMode=host.maintenance, connectionState="connected")
            if name == "recentTask":
                if self.recent_task_ids is None:
                    return None
                if isinstance(self.recent_task_ids, Exception):
                    raise self.recent_task_ids
                return vim.Task.Array([vim.Task(key, self) for key in self.recent_task_ids])
            if name == "config":
                return NS(storageDevice=NS(scsiLun=[self._native(d) for d in host.disks if d.present]))
            if name == "configManager":
                return NS(storageSystem=vim.host.StorageSystem("storage", self), vsanSystem=vim.host.VsanSystem("vsan", self),
                          vsanInternalSystem=vim.host.VsanInternalSystem("internal", self))
        raise AssertionError(f"未预期的属性 {type(mo).__name__}.{name}")

    def InvokeMethod(self, mo, info, params):
        method = info.wsdlName
        args = {p.name: v for p, v in zip(info.params, params) if v is not None}
        if method == "CreateCollectorForTasks":
            self.history_filters.append(args["filter"])
            key = f"history-{len(self.history_filters)}"
            self.collectors[key] = 0
            return vim.TaskHistoryCollector(key, self)
        if method in {"ReadNextTasks", "ReadPreviousTasks"}:
            if self.history_read_error:
                raise self.history_read_error
            position = self.collectors[mo._moId]
            if method == "ReadNextTasks":
                start, end = position, min(len(self.history), position + args["maxCount"])
                self.collectors[mo._moId] = end
            else:
                start, end = max(0, position - args["maxCount"]), position
                self.collectors[mo._moId] = start
            return vim.TaskInfo.Array(self.history[start:end])
        if method == "DestroyCollector":
            self.destroy_attempts.append(mo._moId)
            if self.history_destroy_error:
                raise self.history_destroy_error
            del self.collectors[mo._moId]
            self.destroyed_collectors.append(mo._moId)
            return None
        if method == "VsanGetResourceCheckStatus":
            spec = args.get("resourceCheckSpec")
            if spec:
                assert list(spec.entities) == [self.node_uuid]
                return self.estimates[spec.maintenanceSpec.vsanMode.objectAction]
            if self.busy_reads:
                self.busy_reads -= 1
                return vim.vsan.ResourceCheckStatus(status="resourceCheckRunning")
            return vim.vsan.ResourceCheckStatus(status="resourceCheckCompleted")
        if method == "QueryDiskMappings":
            host = self.snapshot.host(self.host_id)
            return [vim.vsan.host.DiskMapInfoEx(mapping=vim.vsan.host.DiskMapping(
                ssd=self._native(host.disk(g.cache)), nonSsd=[self._native(host.disk(name)) for name in g.members
                    if not (self.hide_old_map and name == OLD)]),
                isMounted=True, isAllFlash=True, isDataEfficiency=False) for g in host.groups]
        if method == "RetrieveDiskPartitionInfo":
            host = self.snapshot.host(self.host_id)
            return [NS(deviceName=d.path, spec=NS(partitionFormat=d.partition_format,
                        partition=[NS(partition=p.number, type=p.kind, startSector=p.start_sector, endSector=p.end_sector)
                                   for p in d.partitions or []])) for d in host.disks if d.path in args["devicePath"]]
        if method == "QueryObjectsOnPhysicalVsanDisk":
            self.component_reads.append(list(args["disks"]))
            return json.dumps(self.component_payload)
        self.calls.append((method, mo, args))
        if method == self.drop_request:
            raise ConnectionError(f"Fake request left the client {SECRET}")
        if info.result is vim.Task:
            task_id = f"task-{len(self.calls)}"
            self.tasks[task_id] = dict(method=method, arguments=args, polls=0, result=None)
            return vim.Task(task_id, self)
        return self._effect(method, args)

    def _task_info(self, key):
        t = self.tasks[key]
        t["polls"] += 1
        if t["method"] == self.task_fault:
            return vim.TaskInfo(key=key, state="error", error=vmodl.LocalizedMethodFault(
                fault=vim.fault.InvalidState(msg=f"构造故障 {SECRET}"), localizedMessage=f"admin-fixture {SECRET}"))
        if t["polls"] == 1:
            return vim.TaskInfo(key=key, state="running", progress=37)
        if t["polls"] == 2:
            t["result"] = self._effect(t["method"], t["arguments"])
        return vim.TaskInfo(key=key, state="success", result=t["result"])

    def _effect(self, method, args):
        host = self.snapshot.host(self.host_id)
        group = host.groups[0]
        if method == "EnterMaintenanceMode_Task":
            host.maintenance = True
            # No undocumented runtime data migration field.
            host.maintenance_mode = None
        elif method == "ExitMaintenanceMode_Task":
            host.maintenance = False
            host.maintenance_mode = None
        elif method in {"TurnDiskLocatorLedOn_Task", "TurnDiskLocatorLedOff_Task"}:
            disk = next(d for d in host.disks if d.device_uuid == args["scsiDiskUuids"][0])
            disk.locator_on = method == "TurnDiskLocatorLedOn_Task"
            return vim.host.StorageSystem.DiskLocatorLedResult.Array([])
        elif method == "RemoveDisk_Task":
            old = host.disk(args["disk"][0].canonicalName)
            group.members.remove(old.name)
            old.group_id = old.role = old.vsan_uuid = None
            old.eligible, old.qualification, old.occupied = True, "eligible", False
            self.snapshot.degraded, self.snapshot.degraded_ids = 0, []
            return vim.vsan.host.DiskResult.Array([])
        elif method == "UpdateDiskPartitions":
            new = next(d for d in host.disks if d.path == args["devicePath"])
            new.partitions, new.eligible, new.qualification = [], True, "eligible"
        elif method == "InitializeDiskMappings":
            new = host.disk(args["spec"].capacityDisks[0].canonicalName)
            group.members.append(new.name)
            new.group_id, new.role, new.vsan_uuid = group.id, "capacity", "claimed-" + new.device_uuid
            new.eligible, new.qualification, new.occupied = False, "inUse", True
            self.snapshot.sync = Sync(objects=0, bytes=0)
            return vim.vsan.host.DiskMapResult.Array([])
        elif method == "VsanQueryVcClusterHealthSummary":
            stamp = datetime.now(UTC)
            self.snapshot.evidence["health"] = Evidence(source="构造缓存回读", generated_at=stamp.isoformat())
            return vim.cluster.VsanClusterHealthSummary(overallHealth="green", timestamp=stamp)
        elif method == "VsanPerformResourceCheck":
            self._refresh_estimate(args["resourceCheckSpec"].maintenanceSpec.vsanMode.objectAction)
        return None

    def swap(self):
        host = self.snapshot.host(HOST)
        host.disks = [d for d in host.disks if d.name != OLD]
        for disk in replacement_devices(self.scenario):
            disk.partition_format = "gpt"
            host.disks.append(disk)
