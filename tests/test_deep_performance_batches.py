from datetime import UTC, datetime
from types import SimpleNamespace as NS

from vstacklens.deep.perf_batch import PerformanceBatches


def specifications(count):
    return [NS(entity=NS(_moId=f"vm-{i}"), intervalId=300, metricId=[NS(counterId=1, instance="")])
            for i in range(count)]


class Manager:
    def __init__(self, broken=None):
        self.calls, self.broken = [], broken
    def QueryPerf(self, querySpec):
        self.calls.append(len(querySpec))
        if any(spec.entity._moId == self.broken for spec in querySpec):
            raise PermissionError("offline object access failure")
        return [NS(entity=spec.entity, sampleInfo=[NS(timestamp=datetime(2026, 11, 6, tzinfo=UTC))],
                   value=[NS(id=NS(counterId=1, instance=""), value=[int(spec.entity._moId.split("-")[1])])])
                for spec in reversed(querySpec)]


def values(batch, specs):
    return {spec.entity._moId: [result.value[0].value for result in batch.lookup(spec)] for spec in specs}


def test_batch_and_individual_queries_match_even_when_response_order_differs():
    specs = specifications(130)
    manager, serial_manager = Manager(), Manager()
    batch = PerformanceBatches(manager, batch_size=75, concurrency=4)
    serial = PerformanceBatches(serial_manager, batch_size=1, concurrency=1)
    batch.preload(specs)
    serial.preload(specs)
    assert values(batch, specs) == values(serial, specs)
    assert sorted(manager.calls) == [55, 75] and len(serial_manager.calls) == 130


def test_one_bad_object_does_not_discard_other_objects_in_same_batch():
    specs = specifications(8)
    batch = PerformanceBatches(Manager("vm-3"), batch_size=75)
    batch.preload(specs)
    assert len([spec for spec in specs if batch.lookup(spec)]) == 7
    assert not batch.lookup(specs[3])
    assert batch.summary()["failed_object_count"] == 1


def test_server_batch_limit_is_automatically_split():
    class Limited(Manager):
        def QueryPerf(self, querySpec):
            if len(querySpec) > 2:
                raise ValueError("offline maxQueryMetrics")
            return super().QueryPerf(querySpec)
    specs = specifications(9)
    batch = PerformanceBatches(Limited(), batch_size=75)
    batch.preload(specs)
    assert all(batch.lookup(spec) for spec in specs)
    assert batch.summary()["failed_object_count"] == 0


def test_enhanced_performance_keeps_completed_batch_when_memory_stops_the_next(monkeypatch):
    from pyVmomi import vim
    from vstacklens.deep.contracts import CapabilityStatus, DeepEntity
    from vstacklens.deep.interfaces import DeepCollectionPolicy
    from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector

    class ManagerWithPressure(Manager):
        perfCounter = [NS(key=1, nameInfo=NS(key="usage"), groupInfo=NS(key="cpu"))]

        def QueryAvailablePerfMetric(self, **_kwargs):
            return [NS(counterId=1, instance="")]

    manager = ManagerWithPressure()
    owner = PyVmomiDeepCollector("fixture", "user", "secret")
    monkeypatch.setattr(owner, "_entity", lambda entity, kind: DeepEntity(
        type="HostSystem", stable_id=entity._moId, display_ref=entity._moId,
    ))
    records, capabilities = owner._collect_enhanced_perf_records(
        NS(perfManager=manager), [vim.HostSystem("host-1"), vim.HostSystem("host-2")], [],
        "fixture", "2026-11-06T00:00:00Z", DeepCollectionPolicy(perf_batch_size=1, vcenter_concurrency=1),
        resource_guard=lambda: "memory_limit_exceeded" if manager.calls else None,
    )
    assert manager.calls == [1]
    assert [record.entity.stable_id for record in records] == ["host-1"]
    cpu = next(item for item in capabilities if item.id == "enhanced.perf.cpu")
    assert cpu.status == CapabilityStatus.LIMITED and cpu.detail["reason"] == "memory_limit_exceeded"
