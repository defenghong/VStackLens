"""Deterministic device and task observations persisted separately from the journal."""
from __future__ import annotations

from pydantic import Field

from ..model import MODES, Data, Evidence, HealthItem, Snapshot, Sync, now
from .gates import check_operation, host_group_capacity
from .operations import (
    ADD, CLEAR, ENTER, EXIT, HEALTH, LED_OFF, LED_ON, REMOVE, REMOVE_MIGRATION_REJECTED, RESCAN,
    Operation, new_context, same_group,
)
from .scenarios import ADDRESS, INSTANCE, GIB, replacement_devices


class SimTask(Data):
    op: Operation
    remaining: int
    total: int


class SimState(Data):
    record_id: str
    snapshot: Snapshot
    scenario: str
    active_task: SimTask | None = None
    receipts: dict[str, str] = Field(default_factory=dict)
    task_errors: dict[str, str] = Field(default_factory=dict)
    lit: list[str] = Field(default_factory=list)
    swapped: bool = False
    rescans: int = 0
    health_retests: int = 0
    sync_ticks: int = 0
    simulated_seconds: int = 0
    maintenance_clock: int = 0
    withheld_free: int | None = None
    faults: list[str] = Field(default_factory=list)
    timeouts_left: int = 0
    rejections: list[dict] = Field(default_factory=list)


class SimulatedBackend:
    def __init__(self, repo, state: SimState):
        self.repo = repo
        self.state = state

    @classmethod
    def new(cls, repo, record_id, snapshot, scenario):
        if snapshot.origin != "simulation" or snapshot.environment[:2] != (ADDRESS, INSTANCE):
            raise PermissionError("模拟后端仅接收内置演练环境")
        backend = cls(repo, SimState(record_id=record_id, snapshot=snapshot.model_copy(deep=True), scenario=scenario))
        backend.save()
        return backend

    @classmethod
    def load(cls, repo, record_id):
        state = SimState.model_validate(repo.load_simulation(record_id))
        if state.record_id != record_id or state.snapshot.origin != "simulation":
            raise ValueError("模拟现场与记录编号或来源不一致")
        return cls(repo, state)

    def save(self):
        self.repo.save_simulation(self.state.record_id, self.state.model_dump(mode="json"))

    def read(self, run=None) -> Snapshot:
        if run and run.phase == "execute" and run.step == 4:
            self._scheduled_fault(run)
        if self.state.timeouts_left:
            self.state.timeouts_left -= 1
            self.save()
            raise TimeoutError("构造读取超时")
        result = self.state.snapshot.model_copy(deep=True)
        result.captured_at = now()
        return result

    def read_removal_impact(self, run):
        result = self.read(run)
        _, old, _ = run.plan.target()
        result.observations["component_payload"] = {
            "objects_on_disks": {old.vsan_uuid: ["演练对象 A"]},
            "lsom_objects": {"演练组件 A": {"content": {"diskUuid": old.vsan_uuid, "compositeUuid": "演练对象 A"}}},
        }
        result.evidence["disk_dependencies"] = Evidence(source="离线构造的目标盘观察")
        return result

    def _scheduled_fault(self, run):
        s = self.state
        if s.scenario not in {"S-15", "S-16", "S-16-twice", "S-17"} or s.faults:
            return
        s.faults.append(s.scenario)
        host = s.snapshot.host(run.plan.host_id)
        if s.scenario == "S-15":
            host.maintenance = False
            host.maintenance_mode = None
            self._return_capacity(host)
        elif s.scenario.startswith("S-16"):
            s.timeouts_left = 2 if s.scenario.endswith("twice") else 1
        else:
            s.snapshot.capacity_free = 10 * GIB
            estimate = host.estimates[run.plan.migration]
            estimate.feasible = False
            estimate.reason = "可用空间减少，所选方式无法继续"
        self.save()

    def _return_capacity(self, host):
        state = self.state
        if state.withheld_free is None:
            return
        snapshot = state.snapshot
        capacity = host_group_capacity(host)
        if capacity is None or snapshot.capacity_total is None or snapshot.capacity_free is None:
            raise ValueError("模拟退出时的容量证据不完整")
        snapshot.capacity_total += capacity
        snapshot.capacity_free = min(snapshot.capacity_total, snapshot.capacity_free + state.withheld_free)
        state.withheld_free = None

    def _gate(self, op, run, allowed_vcenters, fresh):
        if run.id != self.state.record_id or fresh.origin != "simulation" or fresh.environment[:2] != (ADDRESS, INSTANCE):
            raise PermissionError("模拟环境与本次记录不一致")
        check_operation(op, run, allowed_vcenters, fresh, lit=self.state.lit,
                        swapped=self.state.swapped, health_retests=self.state.health_retests)

    def apply(self, op: Operation, run, allowed_vcenters: list[tuple[str, str]]) -> None:
        """The sole dispatch point. There are no SDK or network objects here."""
        state = self.state
        try:
            self._gate(op, run, allowed_vcenters, state.snapshot)
            if op.key in state.receipts or state.active_task is not None:
                raise PermissionError("已有执行回执或待观察任务，不能重复发出")
        except PermissionError as exc:
            state.rejections.append({"at": now(), "method": op.method, "step": op.step, "reason": str(exc)})
            self.save()
            raise
        state.receipts[op.key] = now()
        if op.method in {ENTER, REMOVE}:
            ticks = 120 if state.scenario == "S-12" and op.method == ENTER else 3
            state.active_task = SimTask(op=op, remaining=ticks, total=ticks)
            state.snapshot.sync = Sync(objects=ticks, bytes=ticks * GIB)
        else:
            self._change(op, run)
        self.save()

    def _change(self, op: Operation, run):
        s = self.state
        snapshot = s.snapshot
        host = snapshot.host(run.plan.host_id)
        _, old, original = run.plan.target()
        group = host.group(original.id)
        name = old.name if op.side == "old" else run.new_disk.name if op.side == "new" else None
        disk = host.disk(name)
        if op.method == ENTER:
            capacity = host_group_capacity(host)
            if (capacity is None or snapshot.capacity_total is None or snapshot.capacity_free is None
                    or capacity >= snapshot.capacity_total):
                raise ValueError("模拟进入维护的容量证据不完整")
            s.withheld_free = min(capacity, snapshot.capacity_free)
            snapshot.capacity_total -= capacity
            snapshot.capacity_free -= s.withheld_free
            host.maintenance, host.maintenance_mode, host.maintenance_since = True, run.plan.migration, now()
            s.maintenance_clock = s.simulated_seconds
        elif op.method == EXIT:
            self._return_capacity(host)
            host.maintenance, host.maintenance_mode, host.maintenance_since = False, None, None
        elif op.method == REMOVE:
            group.members.remove(name)
            disk.group_id, disk.role, disk.vsan_uuid = None, None, None
            disk.eligible, disk.occupied, disk.qualification, disk.usage = True, False, "eligible", []
            snapshot.degraded, snapshot.degraded_ids = 0, []
        elif op.method == RESCAN:
            s.rescans += 1
        elif op.method == CLEAR:
            disk.partitions, disk.eligible, disk.qualification = [], True, "eligible"
        elif op.method == ADD:
            group.members.append(name)
            disk.group_id, disk.role = group.id, "capacity"
            disk.vsan_uuid = (old.vsan_uuid if op.side == "old" else "claimed-" + disk.device_uuid)
            disk.eligible, disk.occupied, disk.qualification, disk.usage = False, True, "inUse", ["当前 vSAN 磁盘组"]
            disk.health = "重新同步中"
            s.sync_ticks = 3
            snapshot.sync = Sync(objects=3, bytes=36 * GIB, eta_seconds=180)
        elif op.method in {LED_ON, LED_OFF}:
            disk.locator_on = op.method == LED_ON
            if disk.locator_on:
                s.lit.append(name)
            else:
                s.lit.remove(name)
        elif op.method == HEALTH:
            s.health_retests += 1
            snapshot.health_color = "green"
            snapshot.health = [HealthItem(name="构造复测：集群连通性", id="clusterpartition", status="green")]
            snapshot.evidence["health"] = Evidence(source="本次模拟健康复测", generated_at=now())

    def advance_observation(self, run):
        s = self.state
        task = s.active_task
        if not task and not s.sync_ticks:
            return
        s.simulated_seconds += 60
        if task:
            task.remaining -= 1
            s.snapshot.sync = Sync(objects=task.remaining, bytes=task.remaining * GIB)
            if not task.remaining:
                host = s.snapshot.host(run.plan.host_id)
                mode = task.op.parameters.get("maintenanceSpec", {}).get("vsanMode", {}).get("objectAction")
                # A persisted Task from before the current gate can still be
                # present in the simulator. Model the vCenter rejection there.
                if task.op.method == REMOVE and host.maintenance is True and mode in MODES:
                    s.task_errors[task.op.key] = REMOVE_MIGRATION_REJECTED
                else:
                    self._change(task.op, run)
                s.active_task = None
        elif s.sync_ticks:
            s.sync_ticks -= 1
            s.snapshot.sync = Sync(objects=s.sync_ticks, bytes=s.sync_ticks * 12 * GIB, eta_seconds=s.sync_ticks * 60)
            if not s.sync_ticks:
                host = s.snapshot.host(run.plan.host_id)
                for disk in host.disks:
                    if disk.health == "重新同步中":
                        disk.health = "green"
        self.save()

    def observe_swap(self, run):
        """Represent the operator's physical swap, never a software write."""
        if self.state.swapped:
            return
        host = self.state.snapshot.host(run.plan.host_id)
        old = host.disk(run.plan.disk_name)
        if old:
            old.present, old.state, old.locator_on = False, "missing", None
        if run.plan.disk_name in self.state.lit:
            self.state.lit.remove(run.plan.disk_name)
        target = (next(h for h in self.state.snapshot.hosts if h.id != host.id)
                  if self.state.scenario == "S-08-foreign" else host)
        target.disks.extend(replacement_devices(self.state.scenario))
        self.state.swapped = True
        if self.state.scenario == "S-19":
            self.state.simulated_seconds += 61 * 60
        self.save()

    def verified(self, op, run, snapshot):
        host = snapshot.host(run.plan.host_id)
        _, old, group = run.plan.target()
        name = old.name if op.side == "old" else run.new_disk.name if op.side == "new" else None
        disk = host.disk(name)
        remaining = set(group.members) - {old.name}
        if op.key not in self.state.receipts or self.state.active_task or op.key in self.state.task_errors:
            return False
        if op.method == ENTER:
            return host.maintenance is True and host.maintenance_mode == run.plan.migration and snapshot.sync and snapshot.sync.idle
        if op.method == REMOVE:
            return same_group(run, snapshot, remaining) and disk and disk.group_id is None
        if op.method == ADD:
            return same_group(run, snapshot, remaining | {name}) and disk and bool(disk.vsan_uuid)
        if op.method == RESCAN:
            return self.state.rescans == 1 and host.disks is not None
        if op.method == CLEAR:
            return disk is not None and new_context(disk) == new_context(run.new_disk) and disk.partitions == [] and disk.eligible is True
        if op.method in {LED_ON, LED_OFF}:
            return disk is not None and disk.locator_on is (op.method == LED_ON)
        if op.method == HEALTH:
            return self.state.health_retests == 1 and snapshot.health_color == "green"
        if op.method == EXIT:
            return host.maintenance is False
        return False
