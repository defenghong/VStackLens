from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import Capability, DatasetRecord, DeepDataset, DeepEntity, DeepSource, DeepWindow
from vstacklens.deep.interfaces import DeepCollectionPolicy
from vstacklens.deep.performance import normalize_scheduling_inputs, ready_percent, scheduling_basis
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector


def dataset_with_ready(values, count=2, entity_type="VirtualMachine"):
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.records = [DatasetRecord(
        record_id="ready", dataset_id=dataset.dataset_id, kind="perf",
        entity=DeepEntity(type=entity_type, stable_id="test-object"),
        collected_at_utc="2026-09-21T01:00:00Z", source=DeepSource(api="synthetic.QueryPerf"),
        window=DeepWindow(start="2026-09-21T00:30:00Z", end="2026-09-21T01:00:00Z",
                          sample_count=len(values), interval_sec=300),
        selector={"counter": "cpu.ready", "family": "enhanced.perf.cpu"},
        value={"max": max(values)}, unit="percent", raw_pointer="perf/perf.ndjson#ready",
        metadata={"vcpu_count": count, "sample_values": values, "enhanced": True},
    )]
    dataset.capability.capabilities.append(Capability(id="enhanced.perf.cpu", name="CPU", status="AVAILABLE"))
    return dataset


def ready_result(dataset):
    rule = next(item for item in BUILTIN_DEEP_RULES if item.rule_id == "ENHANCED-CPU-001")
    return DeepAnalyzer().analyze(dataset, rules=(rule,))


def test_vcpu_formula_and_running_denominator():
    assert ready_percent(60000, 300, 4) == 5
    vm = lambda count, state: NS(config=NS(hardware=NS(numCPU=count)), runtime=NS(powerState=state))
    assert scheduling_basis(NS(vm=[vm(2, "poweredOn"), vm(4, "poweredOn"), vm(64, "poweredOff")]),
                            virtual_machine=False)["vcpu_count"] == 6
    assert scheduling_basis(vm(4, "poweredOn"), virtual_machine=True)["vcpu_count"] == 4
    assert scheduling_basis(NS(vm=[vm(None, "poweredOn")]), virtual_machine=False)["vcpu_count"] is None


@pytest.mark.parametrize("raw,priority", [(10, "P2"), (20, "P1")])
def test_vm_ready_priority_after_normalizing(raw, priority):
    result = ready_result(dataset_with_ready([raw] * 6))
    finding = result.findings[0]
    assert finding.display_priority == priority
    assert finding.entities[0].type == "VirtualMachine"
    assert finding.category == "current_risk"
    assert f"{raw / 2:.2f}%" in finding.fact


def test_missing_denominator_never_passes_or_finds_and_old_input_is_unchanged():
    dataset = dataset_with_ready([54.1] * 6, count=None, entity_type="HostSystem")
    result = ready_result(dataset)
    assert result.rule_results[0].status == "INSUFFICIENT_DATA"
    assert "分母" in result.rule_results[0].reason
    assert not result.findings
    assert dataset.records[0].metadata["sample_values"] == [54.1] * 6


def test_separate_spikes_and_missing_intervals_do_not_form_sustained_ready():
    dataset = dataset_with_ready([20, 20, 20, 2, 20, 20, 20])
    assert not ready_result(dataset).findings
    dataset = dataset_with_ready([20] * 6)
    start = datetime(2026, 9, 21, tzinfo=UTC)
    dataset.records[0].metadata["sample_timestamps"] = [
        (start + timedelta(minutes=index * 10)).isoformat() for index in range(6)
    ]
    assert not ready_result(dataset).findings


def test_host_fallback_is_explicit_estimate():
    result = ready_result(dataset_with_ready([20] * 6, entity_type="HostSystem"))
    assert "估算" in result.findings[0].diagnosis_boundary
    assert "估算" in result.findings[0].fact


def test_one_inspection_daily_samples_are_insufficient_for_trend():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.records = [record for record in dataset.records if record.record_id.startswith("trend-")]
    for record in dataset.records:
        record.dataset_id = dataset.dataset_id
    rule = next(item for item in BUILTIN_DEEP_RULES if item.rule_id == "CAP-DEEP-001")
    result = DeepAnalyzer().analyze(dataset, rules=(rule,))
    assert result.rule_results[0].status == "INSUFFICIENT_DATA"
    assert "至少 3 次独立巡检" in result.rule_results[0].reason
    assert not result.findings


def test_new_collection_queries_vm_ready_and_records_vcpu_basis(monkeypatch):
    from pyVmomi import vim
    monkeypatch.setattr(vim, "PerformanceManager", NS(MetricId=NS, QuerySpec=NS))
    vm = NS(name="synthetic-vm", _moId="vm-fixture", config=NS(hardware=NS(numCPU=4)),
            runtime=NS(powerState="poweredOn", host=None))
    stamp = datetime(2026, 9, 21, tzinfo=UTC)
    queried = []
    counter = NS(key=1, nameInfo=NS(key="ready"), groupInfo=NS(key="cpu"), unitInfo=NS(key="millisecond"))

    def query(querySpec):
        queried.append(querySpec[0].entity)
        return [NS(sampleInfo=[NS(timestamp=stamp + timedelta(minutes=5 * i)) for i in range(6)],
                   value=[NS(value=[60000] * 6)])]

    manager = NS(perfCounter=[counter], QueryAvailablePerfMetric=lambda **kw: [NS(counterId=1, instance="")],
                 QueryPerf=query)
    records, _ = PyVmomiDeepCollector("fixture", "u", "p")._collect_enhanced_perf_records(
        NS(perfManager=manager), [], [], "synthetic", stamp.isoformat(), DeepCollectionPolicy(), vms=[vm],
    )
    assert queried == [vm]
    assert records[0].entity.type == "VirtualMachine"
    assert records[0].metadata["vcpu_count"] == 4
    dataset = dataset_with_ready([1] * 6)
    dataset.records = records
    normalized, _ = normalize_scheduling_inputs(dataset)
    assert normalized.records[0].metadata["sample_values"] == [5] * 6
