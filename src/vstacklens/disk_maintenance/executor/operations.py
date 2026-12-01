"""Approved operations and immutable descriptions of their scope."""
from __future__ import annotations

from types import MappingProxyType
from typing import Literal

from ..model import FULL, Data, Evidence, MODES, Snapshot, digest
from ..planning.plan import REMOVE_ACTION, REMOVE_REVIEW_NOTE
from .state import Run

ENTER = "HostSystem.EnterMaintenanceMode_Task"
LED_ON = "HostStorageSystem.TurnDiskLocatorLedOn_Task"
REMOVE = "HostVsanSystem.RemoveDisk_Task"
RESCAN = "HostStorageSystem.RescanAllHba"
CLEAR = "HostStorageSystem.UpdateDiskPartitions"
ADD = "VsanVcDiskManagementSystem.InitializeDiskMappings"
HEALTH = "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary"
LED_OFF = "HostStorageSystem.TurnDiskLocatorLedOff_Task"
EXIT = "HostSystem.ExitMaintenanceMode_Task"
RESOURCE_CHECK = "VsanResourceCheckSystem.VsanPerformResourceCheck"
ENTER_MODE_SOURCE = "本次进入维护时指定"
REMOVE_MIGRATION_REJECTED = (
    "Host already in maintenance mode, remove disk/diskgroup with evacuate all data or ensure accessibility is not supported"
)
# This candidate shares HostScsiDisk parameters with RemoveDisk and has not
# been shown to help with a lost native handle. It has no dispatch path.
CANDIDATES = MappingProxyType({"VsanVcDiskManagementSystem.RemoveDiskEx": False})

WHITELIST = MappingProxyType({
    ENTER: (3,), LED_ON: (4, 8), REMOVE: (5,), RESCAN: (7,), CLEAR: (8,),
    ADD: (9,), HEALTH: (10,), LED_OFF: (11,), EXIT: (12,),
})
UNDO_WHITELIST = MappingProxyType({ADD: (5,), LED_OFF: (11,), EXIT: (12,)})


class Operation(Data):
    step: int
    method: str
    phase: Literal["execute", "undo", "preflight"]
    side: Literal["old", "new"] | None = None
    target: dict
    parameters: dict

    @property
    def key(self):
        if self.phase == "preflight":
            return f"preflight/{self.parameters.get('mode')}"
        return f"{self.phase}/{self.step}/{self.method}/{self.side or '-'}"


class ExecutionError(RuntimeError):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


def device_binding(disk) -> dict:
    return {**disk.identity(), "vsan_uuid": disk.vsan_uuid, "capacity": disk.capacity,
            "media": disk.media, "location": disk.location, "path": disk.path}


def new_context(disk) -> str:
    return digest(device_binding(disk))


def partition_context(disk) -> str:
    context = {"device": device_binding(disk), "partitions": [p.model_dump() for p in disk.partitions or []]}
    if disk.partition_format is not None:
        context["format"] = disk.partition_format
    return digest(context)


def new_review(disk) -> str:
    return digest(disk.model_dump(mode="json", exclude={"locator_on"}))


def exit_context(run: Run) -> str:
    return digest([run.id, run.phase, run.plan.binding(), "exit"])


def operation(run: Run, method: str, *, side=None) -> Operation:
    plan = run.plan
    host, old, group = plan.target()
    disk = old if side == "old" else run.new_disk if side == "new" else None
    env, instance, cluster = plan.baseline.environment
    target = dict(address=env, instance_uuid=instance, cluster_id=cluster, host_id=host.id,
                  host_uuid=host.uuid, group_id=group.id)
    if disk:
        target["disk"] = device_binding(disk)
    if method == ENTER:
        params = {"timeout": 0, "evacuatePoweredOffVms": False,
                  "maintenanceSpec": {"vsanMode": {"objectAction": plan.migration}}}
    elif method == REMOVE and side == "old":
        params = {"disk": [device_binding(old)], "maintenanceSpec": {"vsanMode": {"objectAction": REMOVE_ACTION}},
                  "timeout": 0}
    elif method == ADD and disk:
        cache = host.disk(group.cache)
        params = {"spec": {"host": host.id, "cacheDisks": [device_binding(cache)],
                           "capacityDisks": [device_binding(disk)],
                           "creationType": "allFlash" if group.all_flash else "hybrid"}}
    elif method in {LED_ON, LED_OFF} and disk:
        params = {"scsiDiskUuids": [disk.device_uuid]}
    elif method == CLEAR and side == "new":
        params = {"devicePath": disk.path, "spec": {"partition": []}}
        if plan.baseline.origin == "live":
            params["spec"]["partitionFormat"] = disk.partition_format
    elif method == HEALTH:
        params = {"cluster": cluster, "fetchFromCache": False}
    elif method == RESCAN:
        params = {}
    elif method == EXIT:
        params = {"timeout": 0}
    else:
        raise PermissionError("方法、操作阶段或设备不在本次方案内")
    return Operation(step=run.step, phase=run.phase, method=method, side=side,
                     target=target, parameters=params)


def target_member_names(run: Run, snapshot: Snapshot):
    host = snapshot.host(run.plan.host_id)
    _, _, original = run.plan.target()
    group = host.group(original.id) if host and original else None
    return set(group.members) if group else None


def same_group(run: Run, snapshot: Snapshot, members: set[str]) -> bool:
    baseline_host, old, original = run.plan.target()
    host = snapshot.host(run.plan.host_id)
    group = host.group(original.id) if host and original else None
    if (not group or group.cache != original.cache or group.all_flash != original.all_flash
            or group.efficiency != original.efficiency or group.mounted is not True
            or set(group.members) != members or len(group.members) != len(members)):
        return False
    for name in [group.cache, *group.members]:
        expected = run.new_disk if run.new_disk and run.new_disk.name == name else baseline_host.disk(name)
        current = host.disk(name)
        reclaimed = (snapshot.origin == "live" and run.phase == "undo" and name == old.name
                     and any(row.get("status") in {"returned", "verified"}
                             and row.get("operation", {}).get("phase") == "undo"
                             and row.get("operation", {}).get("method") == ADD
                             and row["operation"].get("side") == "old" for row in run.calls))
        if (not expected or not current or current.conflicts or not current.same_device(expected)
                or (not current.vsan_uuid if reclaimed else expected.vsan_uuid and current.vsan_uuid != expected.vsan_uuid)
                or (name != old.name and current.present is not True)
                or current.capacity != expected.capacity or current.media != expected.media
                or current.location != expected.location or current.path != expected.path
                or current.group_id != group.id or current.role != ("cache" if name == group.cache else "capacity")):
            return False
    return True


def assert_scope(plan, snapshot: Snapshot):
    original_host, old, group = plan.target()
    host = snapshot.host(plan.host_id)
    if (snapshot.origin != plan.baseline.origin
            or snapshot.environment != plan.baseline.environment or not snapshot.instance_uuid
            or not original_host or not original_host.uuid or not old or not group or not host or host.uuid != original_host.uuid
            or (snapshot.vcenter_version, snapshot.vcenter_build) != (plan.baseline.vcenter_version, plan.baseline.vcenter_build)
            or (original_host.vsan_node_uuid and host.vsan_node_uuid != original_host.vsan_node_uuid)
            or (host.version, host.build) != (original_host.version, original_host.build)):
        raise PermissionError("方案、vCenter、集群或目标主机身份不一致")
    if snapshot.vxrail is not False or snapshot.architecture != "OSA" or snapshot.vsan_enabled is not True:
        raise PermissionError("此入口只接受已核实的普通 OSA 集群")
    if host.connected is not True or host.lockdown != "lockdownDisabled":
        raise PermissionError("目标主机连接或锁定状态无法核实")
    return host


def assert_plan_identity(run: Run, snapshot: Snapshot):
    if digest(run.plan) != run.plan_digest or run.plan.migration not in MODES:
        raise PermissionError("方案摘要或选定迁移方式与记录不一致")
    return assert_scope(run.plan, snapshot)


def verified_enter(run, host):
    if (host is None or host.maintenance is not True or run.maintenance_lost
            or not run.maintenance_owned or not run.done(3)):
        return False

    step = run.steps["execute:3"]
    before = step.before.host(run.plan.host_id)
    after = step.after.host(run.plan.host_id) if step.after else None
    baseline = run.plan.target()[0]
    if (not before or before.maintenance is not False or not after or after.maintenance is not True
            or host.id != run.plan.host_id or not baseline or not baseline.uuid
            or host.uuid != baseline.uuid or before.uuid != baseline.uuid or after.uuid != baseline.uuid):
        return False
    expected = operation(run, ENTER).model_copy(update={"phase": "execute", "step": 3})
    live = run.plan.baseline.origin == "live"
    sent_field = "dispatch_at" if live else "receipt_at"
    receipts = [row for row in run.calls if row.get("key") == expected.key and row.get(sent_field)]
    if len(receipts) != 1:
        return False
    receipt = receipts[0]
    return bool(receipt.get("status") == "verified" and receipt.get("readback_at")
                and receipt.get("operation") == expected.model_dump(mode="json")
                and (not live or receipt.get("task_state") == "success" and receipt.get("task_id")))


def maintenance_mode_for(run, host):
    if host is None or host.maintenance is not True or run.maintenance_lost:
        return None, None
    if host.maintenance_mode is not None:
        return host.maintenance_mode, "SDK 读回" if run.plan.baseline.origin == "live" else "离线演练"
    if run.plan.baseline.origin == "live" and verified_enter(run, host):
        return run.plan.migration, ENTER_MODE_SOURCE
    return None, None


def removal_block_reason(run, host):
    if not run.maintenance_owned:
        return "主机维护并非本记录发起，第 5 步停止"
    mode, _ = maintenance_mode_for(run, host)
    if mode is None or not verified_enter(run, host):
        return "第 3 步 Task 或本次维护方式未核实，第 5 步停止"
    if mode != FULL or run.plan.migration != FULL:
        return REMOVE_REVIEW_NOTE
    return None


def remove_migration_rejection(error):
    if not isinstance(error, str):
        return False
    fault, _, message = error.partition(" · ")
    return fault == "vmodl.fault.SystemError" and message.strip().rstrip(".") in {
        REMOVE_MIGRATION_REJECTED, "A general system error occurred: " + REMOVE_MIGRATION_REJECTED,
    }


def dispatched_step_five(run):
    return [row for row in run.calls if (row.get("dispatch_at") or row.get("task_id") or row.get("receipt_at"))
            and row.get("operation", {}).get("phase") == "execute"
            and row["operation"].get("step") == 5]


def legacy_remove_failure(run, op):
    if (run.plan.baseline.origin != "live" or run.plan.migration != FULL or run.done(5)
            or op.method != REMOVE or op.phase != "execute" or op.step != 5 or op.side != "old"):
        return None
    old_op = op.model_copy(deep=True)
    old_op.parameters["maintenanceSpec"]["vsanMode"]["objectAction"] = FULL
    old_payload = old_op.model_dump(mode="json")
    rows = [row for row in dispatched_step_five(run) if row.get("key") == op.key
            and row.get("operation") == old_payload and row.get("status") == "task_failed"
            and row.get("task_state") == "error" and row.get("task_id") and row.get("receipt_at") and row.get("dispatch_at")
            and remove_migration_rejection(row.get("error"))]
    return rows[0] if len(rows) == 1 else None


def record_maintenance_mode(run, snapshot):
    host = snapshot.host(run.plan.host_id)
    if host is None:
        return
    key = f"host.{host.id}.maintenance_mode"
    mode, source = maintenance_mode_for(run, host)
    if source == ENTER_MODE_SOURCE:
        snapshot.evidence[key] = Evidence(source=source, read_at=snapshot.captured_at, reason=mode)
    elif (entry := snapshot.evidence.get(key)) and entry.source == ENTER_MODE_SOURCE:
        snapshot.evidence.pop(key)


def in_approved_maintenance(run, host):
    mode, _ = maintenance_mode_for(run, host)
    return mode in MODES and mode == run.plan.migration


def new_devices(snapshot: Snapshot, baseline: Snapshot):
    new = []
    for host in snapshot.hosts or []:
        original = baseline.host(host.id)
        known = (original.disks or []) if original else []
        new.extend((host.id, disk) for disk in host.disks or [] if disk.present is True and disk.has_device_identity
                   and not any(disk.shares_identifier(previous) for previous in known))
    return new


def old_absent(host, old, snapshot=None) -> bool:
    if snapshot is not None and snapshot.origin == "live":
        inventory = snapshot.evidence.get(f"host.{host.id}.inventory")
        if not inventory or inventory.state != "read":
            return False
    if host.disks is None or not old.has_device_identity:
        return False
    if any(not disk.name or (old.serial is None and not disk.device_uuid) for disk in host.disks):
        return False
    matches = [disk for disk in host.disks if disk.shares_identifier(old)]
    return not matches or len(matches) == 1 and matches[0].same_device(old) and matches[0].present is False
