from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest

from test_deep_knowledge_rules import CLUSTER, END, fixture_dataset, record
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import Capability, DeepEntity
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.vsan_congestion import response_samples


def _sample(dataset, entity, identifier, values, stamps):
    capability = dataset.capability.get("vsan.congestion")
    if capability:
        capability.status = type(capability.status).AVAILABLE
    row = record(dataset, entity, "vsan_perf", {"max": max(values)}, rule=identifier)
    row.finding = True
    row.unit = "millisecond" if identifier == "VSAN-DEEP-006" else "count"
    row.window = row.window.model_copy(update={"start": min(stamps).isoformat(), "end": max(stamps).isoformat(), "sample_count": len(values)})
    row.metadata.update(sample_values=values, sample_timestamps=[stamp.isoformat() for stamp in stamps])
    row.raw_pointer += identifier
    return row


@pytest.mark.parametrize("other_cluster,late,latency,priority", [
    (False, False, 19.9, "P3"), (False, False, 20, "P2"), (False, False, 50, "P2"),
    (True, False, 30, "P3"), (False, True, 30, "P3"),
])
def test_congestion_uses_same_cluster_and_high_sample_time(other_cluster, late, latency, priority):
    dataset = fixture_dataset()
    when = END - timedelta(minutes=5)
    other = DeepEntity(type="ClusterComputeResource", stable_id="other-cluster", display_ref="其他集群") if other_cluster else CLUSTER
    dataset.records = [
        _sample(dataset, CLUSTER, "VSAN-DEEP-005", [2, 0], [when, END]),
        _sample(dataset, other, "VSAN-DEEP-006", [latency, 0], [END if late else when, END + timedelta(minutes=5) if late else END]),
    ]
    dataset.capability.capabilities.append(Capability(id="vsan.congestion", name="拥塞", status="AVAILABLE"))
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == "VSAN-DEEP-005")
    [finding] = DeepAnalyzer().analyze(dataset, rules=(rule,)).findings
    assert finding.title == "vSAN 拥塞" and finding.display_priority == priority
    assert finding.evidence[0].value_summary["value"]["latency_correlated"] is (priority == "P2")


def test_untimed_or_unknown_unit_latency_does_not_upgrade_congestion():
    dataset = fixture_dataset()
    row = _sample(dataset, CLUSTER, "VSAN-DEEP-005", [1], [END])
    latency = _sample(dataset, CLUSTER, "VSAN-DEEP-006", [20000], [END])
    latency.unit = "unknown"
    dataset.records = [row, latency]
    dataset.capability.capabilities.append(Capability(id="vsan.congestion", name="拥塞", status="AVAILABLE"))
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == "VSAN-DEEP-005")
    assert DeepAnalyzer().analyze(dataset, rules=(rule,)).findings[0].display_priority == "P3"


def test_health_and_performance_at_one_time_have_one_conclusion(monkeypatch):
    dataset = fixture_dataset()
    dataset.records = [
        _sample(dataset, CLUSTER, "VSAN-DEEP-005", [2], [END]),
        record(dataset, CLUSTER, "vsan_health", {"status": "ok", "checks": [{"name": "Congestion", "status": "red"}]}),
    ]
    dataset.capability.capabilities.append(Capability(id="vsan.congestion", name="拥塞", status="AVAILABLE"))
    pack = load_knowledge_pack()
    pack = replace(pack, rules=tuple(replace(rule, overlap="") if rule.id == "KB-VSAN-016" else rule for rule in pack.rules))
    monkeypatch.setattr("vstacklens.deep.kb_analysis.load_knowledge_pack", lambda: pack)
    result = DeepAnalyzer().analyze(dataset)
    items = [finding for finding in result.findings if finding.rule_id in {"VSAN-DEEP-005", "knowledge.vsan-016"}]
    [finding] = items
    assert finding.rule_id == "VSAN-DEEP-005" and finding.display_priority == "P2"
    assert any(ref.kind == "vsan_health" for ref in finding.evidence)


def test_vsan_csv_samples_keep_alignment_and_dismiss_invalid_values():
    output = [NS(sampleInfo=f"{(END - timedelta(minutes=5)).isoformat()},{END.isoformat()}",
                 value=[NS(values="10000,NaN"), NS(values="-1,20000")])]
    values, times = response_samples(output)
    assert values == [10000, 20000] and times[-1] == END.isoformat()


def test_valid_samples_without_times_are_retained_without_fabricating_alignment():
    output = [NS(sampleInfo=END.isoformat(), value=[NS(values="1"), NS(values="2,3")])]
    assert response_samples(output) == ([1, 2, 3], [])


def test_old_collector_without_unique_cluster_proof_is_insufficient():
    dataset = fixture_dataset()
    row = _sample(dataset, CLUSTER, "VSAN-DEEP-005", [2], [END])
    row.source.collector = "pyvmomi.deep.vsan.performance"
    dataset.manifest.scope["clusters"] = 2
    dataset.records = [row]
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == "VSAN-DEEP-005")
    result = DeepAnalyzer().analyze(dataset, rules=(rule,))
    assert not result.findings and result.rule_results[0].status == "INSUFFICIENT_DATA"


def test_collector_uses_the_queried_cluster_instead_of_first_inventory_cluster():
    collector = PyVmomiDeepCollector("fixture.invalid", "u", "p")
    clusters = [NS(name="普通集群"), NS(name="存储集群")]
    identifier = collector._entity(clusters[1], "ClusterComputeResource").stable_id
    performance = {"records": [{"metric": "vsan.congestion", "values": [1], "cluster_id": identifier}]}
    [row] = collector._vsan_performance_records(clusters, "fixture", END.isoformat(), performance)
    assert row.entity.stable_id == identifier
    performance["records"][0].pop("cluster_id")
    assert collector._vsan_performance_records(clusters, "fixture", END.isoformat(), performance) == []
    assert performance["record_limitations"]
