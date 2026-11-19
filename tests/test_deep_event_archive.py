from datetime import UTC, datetime, timedelta
import json
from types import SimpleNamespace as NS

from test_deep_engine_repair import isolated_collector
from test_deep_knowledge_rules import END, fixture_dataset
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.completeness import build_completeness
from vstacklens.deep.contracts import DeepDataset
from vstacklens.deep.customer_text import display_time
from vstacklens.deep.dataset import DeepDatasetWriter
from vstacklens.deep.historical_analysis import saved_event_samples
from vstacklens.deep.interfaces import DeepCollectionPolicy


def test_collector_analyzes_older_read_event_beyond_raw_archive_cap(isolated_collector, monkeypatch, tmp_path):
    owner, _ = isolated_collector
    newer = datetime.now(UTC) - timedelta(hours=1)
    older = newer - timedelta(days=5)
    host = NS(name="示例主机", host=NS(_moId="host-42"))

    def history(*_args, **_kwargs):
        owner._event_query_meta = {
            "actual_start": older.isoformat(), "actual_end": newer.isoformat(), "pagination_complete": True,
        }
        return [
            NS(key=23, createdTime=newer, fullFormattedMessage="fixture", host=host),
            NS(key=22, createdTime=older, eventTypeId="esx.problem.vob.vsan.lsom.diskunhealthy",
               fullFormattedMessage="vSAN device naa.abc", host=host),
        ]

    monkeypatch.setattr(owner, "_bounded_events", history)
    dataset = owner.collect(policy=DeepCollectionPolicy(max_raw_events=1))
    assert [event["event_key"] for event in dataset.raw_events] == [23]
    assert [event["event_key"] for event in dataset.event_analysis_inputs] == [22]
    assert saved_event_samples(dataset)[1]["input_pointers"] == ["events/analysis_input.ndjson#L1"]

    portable = DeepDatasetWriter().write(dataset, tmp_path / "portable")
    raw = (portable / "events/raw_event.ndjson").read_text(encoding="utf-8").splitlines()
    analysis_only = (portable / "events/analysis_input.ndjson").read_text(encoding="utf-8").splitlines()
    assert len(raw) == len(analysis_only) == 1 and json.loads(analysis_only[0])["event_key"] == 22

    replay = DeepDataset.from_json(dataset.to_json(tmp_path / "dataset.json"))
    result = DeepAnalyzer().analyze(replay)
    [finding] = [item for item in result.findings if item.rule_id == "knowledge.vsan-001"]
    assert finding.evidence[0].raw_pointer == "events/analysis_input.ndjson#L1"
    assert finding.display_priority == "P1"
    source = next(row for row in result.report.data_completeness if row["data_type"] == "vCenter 事件")
    assert source["actual_start"] == display_time(older.isoformat())
    assert source["actual_end"] == display_time(newer.isoformat())
    assert source["interface_read_count"] == 2 and "原始" not in source["reason"]
    history_log = next(row for row in result.diagnostic.collection_log if row["action"] == "event.history")
    assert history_log["raw_event_truncated"] and history_log["analysis_input_count"] == 2


def test_legacy_cap_keeps_recorded_read_range_without_faking_unsaved_samples(isolated_collector):
    owner, _ = isolated_collector
    dataset = owner.collect()
    dataset.collection_log.append({
        "action": "event.history", "status": "degraded", "reason": "history_decode_gap",
        "actual_start": "2026-10-08T11:29:43Z", "actual_end": "2026-11-07T10:01:13Z",
        "record_count": 10_663, "raw_event_truncated": True,
    })
    row = next(row for row in build_completeness(dataset, ()) if row["data_type"] == "vCenter 事件")
    assert row["actual_start"] == display_time("2026-10-08T11:29:43Z")
    assert row["interface_read_count"] == 10_663 and row["saved_event_count"] == 0
    assert "原始" not in row["reason"]


def test_alarm_analysis_uses_compact_inputs_with_a_zero_raw_cap():
    dataset = fixture_dataset()
    for index in range(20):
        before, after = ("green", "red") if index % 2 else ("red", "green")
        dataset.event_analysis_inputs.append({
            "timestamp": (END - timedelta(minutes=30 - index)).isoformat(), "event_type": "AlarmStatusChangedEvent",
            "event_key": index, "message": f"Alarm '示例告警' changed from {before} to {after}",
            "objects": [{"type": "VirtualMachine", "id": "fixture-vm", "name": "示例虚拟机"}],
        })
    result = DeepAnalyzer().analyze(dataset)
    record = next(item for item in result.supplemental_records if item.metadata["rule_id"] == "CL-DEEP-010")
    assert record.value["change_count"] == 20 and record.metadata["coverage_complete"]
    assert any(item.rule_id == "CL-DEEP-010" for item in result.findings)
