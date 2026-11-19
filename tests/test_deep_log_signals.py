from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import DatasetRecord, DeepDataset, DeepEntity, DeepSource, DeepWindow
from vstacklens.deep.log_signals import decode_log_signals
from vstacklens.deep.policies import default_threshold_registry


def fixture():
    return json.loads(
        (Path(__file__).parent / "fixtures/deep_real_engine_logs.json").read_text(encoding="utf-8")
    )


def log_dataset(lines, window):
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.manifest.created_at_utc = "2026-11-05T05:10:41Z"
    entity = DeepEntity(type="HostSystem", stable_id="sample-host", display_ref="样例主机")
    record = DatasetRecord(
        record_id="retained-log", dataset_id=dataset.dataset_id, kind="log", entity=entity,
        collected_at_utc=dataset.manifest.created_at_utc,
        source=DeepSource(api="vim.DiagnosticManager.BrowseDiagnosticLog"),
        selector={"category": "vmkernel"}, window=DeepWindow.model_validate(window),
        value={"lines": lines, "status": "partial"}, raw_pointer="logs/log.ndjson#sample-host",
        metadata={"pagination_complete": False},
    )
    dataset.records = [record]
    return dataset


def test_real_nfs_latency_count_peak_and_grade():
    data = fixture()["nfs"]
    dataset = log_dataset(data["lines"], data["window"])
    rule = next(item for item in BUILTIN_DEEP_RULES if item.rule_id == "STO-LOG-001")
    analysis = DeepAnalyzer().analyze(dataset, rules=(rule,), thresholds=default_threshold_registry())
    records = [item for item in analysis.supplemental_records if item.metadata["rule_id"] == rule.rule_id]
    assert len(records) == 1
    assert records[0].value["count"] == data["count"] == 51
    assert records[0].value["peak_latency_ms"] == pytest.approx(138.168)
    assert len(records[0].metadata["raw_log_evidence"]) <= 10
    assert "年" in records[0].value["first_seen_display"]
    assert analysis.findings[0].display_priority == "P2"


def test_scsi_latency_microseconds_are_converted_to_milliseconds():
    data = fixture()["nfs"]
    line = (
        "2026-11-04T00:00:00Z ScsiDeviceIO: Device naa.sample-device performance has deteriorated. "
        "I/O latency increased from average value of 52 microseconds to 10470 microseconds."
    )
    records, _ = decode_log_signals(log_dataset([line], data["window"]))
    record = next(item for item in records if item.metadata["rule_id"] == "STO-LOG-001")
    assert record.value["peak_latency_ms"] == pytest.approx(10.47)
    assert record.value["priority"] == "P3"


def driver_dataset(extra_lines=()):
    data = fixture()["driver"]
    dataset = log_dataset([*data["lines"], *extra_lines], data["window"])
    host = dataset.records[0].entity
    dataset.records.append(DatasetRecord(
        record_id="nic-versions", dataset_id=dataset.dataset_id, kind="hardware", entity=host,
        collected_at_utc=dataset.manifest.created_at_utc, source=DeepSource(api="PCI evidence"),
        selector={"rule_id": "HARD-DEEP-002"}, window=dataset.records[0].window,
        value={"devices": [{
            "category": "nic", "driver_name": data["driver"],
            "driver_version": data["driver_version"], "firmware_version": data["firmware_version"],
            "physical_nic": data["nic"],
        }]},
    ))
    return dataset


def test_real_driver_pair_is_one_cycle_with_actual_coverage_frequency():
    dataset = driver_dataset()
    records, _ = decode_log_signals(dataset)
    record = next(item for item in records if item.metadata["rule_id"] == "NET-LOG-001")
    window = fixture()["driver"]["window"]
    duration = (
        datetime.fromisoformat(window["end"].replace("Z", "+00:00"))
        - datetime.fromisoformat(window["start"].replace("Z", "+00:00"))
    ).total_seconds()
    assert record.value["line_count"] == 2
    assert record.value["occurrence_count"] == 1
    assert record.value["coverage_duration_seconds"] == duration
    assert record.value["occurrences_per_minute"] == pytest.approx(round(60 / duration, 4))
    assert record.value["driver_version"] == fixture()["driver"]["driver_version"]
    assert record.value["firmware_version"] == fixture()["driver"]["firmware_version"]
    assert record.value["priority"] is None


@pytest.mark.parametrize(("nic", "priority"), [("vmnic4", "P2"), ("vmnic5", None)])
def test_driver_priority_uses_same_physical_nic_link_loss(nic, priority):
    dataset = driver_dataset([f"2026-11-05T04:47:19Z {nic} linkstate down"])
    records, _ = decode_log_signals(dataset)
    record = next(item for item in records if item.metadata["rule_id"] == "NET-LOG-001")
    assert record.value["priority"] == priority


def test_same_hwrm_command_context_is_not_a_second_finding():
    original = fixture()["driver"]["lines"][0]
    timestamp = original.split(" ", 1)[0]
    extra = f"{timestamp} WARNING: bnxtnet: hwrm_snd_fw_msg:42: [vmnic4 : 0x00000000] firmware command failed"
    records, _ = decode_log_signals(driver_dataset([extra]))
    driver_records = [item for item in records if item.metadata["rule_id"] == "NET-LOG-001"]
    assert len(driver_records) == 1
    assert driver_records[0].value["line_count"] == 3
    assert driver_records[0].value["occurrence_count"] == 1


@pytest.mark.parametrize("ages,priority", [([1, 7, 8], None), ([1, 2, 7], "P3"), ([8, 9, 31], None)])
def test_recent_driver_cycles_are_counted_per_nic_across_error_types(ages, priority):
    dataset = driver_dataset()
    stamp = datetime.fromisoformat(dataset.manifest.created_at_utc)
    dataset.records[0].value["lines"] = [
        f"{(stamp - timedelta(days=age)).isoformat()} WARNING: bnxtnet: func{index}:42: [vmnic4 : 0x0] error"
        for index, age in enumerate(ages)
    ]
    dataset.records[0].value["lines"] += [dataset.records[0].value["lines"][0]]
    rule = next(item for item in BUILTIN_DEEP_RULES if item.rule_id == "NET-LOG-001")
    result = DeepAnalyzer().analyze(dataset, rules=(rule,))
    [finding] = result.report.findings or result.report.historical_attention
    value = finding.evidence[0].value_summary["value"]
    assert finding.title == "网卡驱动报错" and finding.display_priority == priority
    assert value["occurrence_count"] == 3
    assert value.get("recent_occurrence_count", 0) == sum(age <= 7 for age in ages)


def test_link_between_two_distant_driver_cycles_does_not_escalate():
    dataset = driver_dataset()
    dataset.records[0].value["lines"] = [
        "2026-11-05T00:00:00Z WARNING: bnxtnet: func1:42: [vmnic4 : 0x0] error",
        "2026-11-05T02:00:00Z vmnic4: Link is Down",
        "2026-11-05T04:00:00Z WARNING: bnxtnet: func2:42: [vmnic4 : 0x0] error",
    ]
    records, _ = decode_log_signals(dataset)
    driver = next(item for item in records if item.metadata["rule_id"] == "NET-LOG-001")
    assert driver.value["priority"] is None and driver.value["link_down_evidence"] == []


def test_generic_storage_disconnect_and_recovery_are_retained_without_grading():
    rows = [
        "2026-11-04T00:00:00Z NFS: Lost connection to the server sample-nfs",
        "2026-11-04T00:01:00Z NFS: Restored connection to the server sample-nfs",
    ]
    records, _ = decode_log_signals(log_dataset(rows, fixture()["nfs"]["window"]))
    record = next(item for item in records if item.metadata["rule_id"] == "STO-DEEP-001")
    assert record.value == {"failure_count": 1, "recovery_count": 1}
    assert not record.finding and record.window.completeness == 0
