from pathlib import Path

import pytest

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import Capability
from vstacklens.deep.log_signals import decode_log_signals
from test_deep_performance_basis import dataset_with_ready
from test_deep_completeness import log_record, sample_dataset


@pytest.mark.parametrize("values,priority", [([30, 1, 30, 1, 30, 1, 30, 1, 30, 1, 30], None),
                                          ([20] * 6, "P2"), ([50] * 6, "P1")])
def test_storage_latency_requires_six_consecutive_samples(values, priority):
    dataset = dataset_with_ready(values)
    record = dataset.records[0]
    record.selector = {"family": "enhanced.perf.storage", "counter": "disk.maxtotallatency"}
    record.unit = "millisecond"
    dataset.capability.capabilities.append(Capability(id="enhanced.perf.storage", name="存储", status="AVAILABLE"))
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == "ENHANCED-STO-001")
    result = DeepAnalyzer().analyze(dataset, rules=(rule,))
    assert [finding.display_priority for finding in result.findings] == ([priority] if priority else [])


def test_log_latency_discards_low_absolute_values_and_collection_period():
    dataset = sample_dataset()
    dataset.manifest.impact.update(collection_start_utc="2026-11-05T01:00:00Z",
                                   collection_end_utc="2026-11-05T02:00:00Z")
    lines = [
        '2026-11-04T01:00:00Z ScsiDeviceIO: Device naa.test performance has deteriorated to 1300 (us)',
        '2026-11-05T01:30:00Z NFS volume shared performance has deteriorated to 60000 (us)',
        '2026-11-04T01:00:00Z NFS volume shared performance has deteriorated to 60000 (us)',
    ]
    dataset.records = [log_record(dataset, "vmkernel", lines)]
    records, _ = decode_log_signals(dataset)
    storage = [record for record in records if record.metadata["rule_id"] == "STO-LOG-001"]
    assert len(storage) == 1 and storage[0].value["count"] == 1
    assert storage[0].value["excluded_counts"]["inside_collection_window"] == 1
    assert not any(record.value.get("storage_or_device") == "naa.test" for record in storage)
    assert any(item["action"] == "analysis.log_latency_exclusions" for item in dataset.collection_log)
