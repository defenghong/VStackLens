from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DatasetRecord, DeepDataset, DeepEntity, DeepSource, DeepWindow
from vstacklens.deep.kb_analysis import evaluate_knowledge
from vstacklens.deep.kb_predicates import Condition, VersionCondition
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record


END = datetime(2026, 11, 7, 11, tzinfo=UTC)
HOST = DeepEntity(type="HostSystem", stable_id="fixture-esxi", display_ref="示例主机")
CLUSTER = DeepEntity(type="ClusterComputeResource", stable_id="fixture-cluster", display_ref="示例集群")


def fixture_dataset():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.records = []
    dataset.raw_events = []
    dataset.collection_log = []
    dataset.manifest.created_at_utc = END.isoformat()
    dataset.manifest.impact = {"collection_start_utc": (END - timedelta(minutes=4)).isoformat(), "collection_end_utc": END.isoformat()}
    return dataset


def record(dataset, entity, kind, value, *, selector=None, rule=None):
    stamp = dataset.manifest.created_at_utc
    return DatasetRecord(
        record_id=f"{kind}-{entity.stable_id}", dataset_id=dataset.dataset_id, kind=kind, entity=entity,
        collected_at_utc=stamp, source=DeepSource(api="fixture"), value=value, selector=selector or {},
        window=DeepWindow(start=stamp, end=stamp), raw_pointer=f"{kind}/fixture.ndjson",
        metadata={"rule_id": rule} if rule else {},
    )


def history_row(stamp, identifier, message):
    return {
        "timestamp": stamp.isoformat(), "event_type": identifier, "message": message,
        "resolved_entities": [HOST.model_dump()], "input_pointers": ["events/raw_event.ndjson#L1"],
    }


def test_bundled_knowledge_catalog_loads_each_supported_evaluator():
    pack = load_knowledge_pack()
    assert len(pack.rules) == 88 and not pack.errors
    assert {item.evaluator for item in pack.rules} == {"presence", "count", "pair", "config_match", "health_status"}
    assert sum(set(item.sources) <= {"nsx_alarm", "avi_event"} for item in pack.rules) == 16
    assert {"link_down", "host_reboot", "host_disconnected", "host_user_disconnect", "vsan_disk_failed"} <= pack.groups.keys()


@pytest.mark.parametrize("text", [
    "__import__('os')", "count.__class__", "count + 1", "unknown_variable",
    "near_event('other_group', 2)", "task_failed(shutdown)",
])
def test_rule_expressions_reject_anything_outside_the_vocabulary(text):
    with pytest.raises(ValueError):
        Condition(text, "count", {"link_down"})


def test_version_conditions_use_numeric_parts_and_oem_suffix():
    versions = VersionCondition([">=3.1.46", "<4.1.22.0"])
    assert versions.matches("4.1.21.0-1OEM.800")
    assert not versions.matches("4.1.22")
    assert versions.matches("unknown") is None
    assert VersionCondition("==2.9.2.0|2.9.3.0").matches("2.9.3")


def test_bad_yaml_rule_does_not_disable_healthy_neighbours(tmp_path):
    root = tmp_path / "rules"
    root.mkdir()
    source = Path(__file__).parents[1] / "rulepacks/deep-kb-v0/rules/avi.yaml"
    (root / "avi.yaml").write_text(source.read_text(encoding="utf-8") + "\n- id: [\n", encoding="utf-8")
    (tmp_path / "event_groups.yaml").write_text("{}\n", encoding="utf-8")
    loaded = load_knowledge_pack(tmp_path)
    assert len(loaded.rules) == 5
    assert any(row["file"] == "avi.yaml" and "entry" in row for row in loaded.errors)


def test_vob_pair_counts_once_with_cross_source_aliases_and_keeps_recovery():
    dataset = fixture_dataset()
    pack = load_knowledge_pack()
    start = END - timedelta(hours=2)
    vob = LogStream(knowledge=pack, category="vobd")
    vob.feed(f"{start.isoformat()} [vob.net.vmnic.linkstate.down] vmnic4", 45)
    dataset.records.append(log_record(HOST, "vobd", dataset.dataset_id, END.isoformat(), vob.finish(), "fixture"))
    dataset.records.extend([
        record(dataset, HOST, "config", {"switch_count": 1, "uplink_switches": [
            {"key": "vSwitch0", "uplink_count": 2, "uplinks": ["vmnic4", "vmnic5"]},
        ]}, rule="NET-DEEP-003"),
        record(dataset, HOST, "inventory", {"vmnic_down": {"vmnic4": False, "vmnic5": False}},
               selector={"inventory_kind": "knowledge_host"}),
    ])
    samples = [
        history_row(start + timedelta(seconds=3), "esx.problem.net.vmnic.linkstate.down", "vmnic4 link down"),
        history_row(start + timedelta(minutes=3), "esx.clear.net.vmnic.linkstate.up", "vmnic4 link up"),
    ]
    result = evaluate_knowledge(dataset, samples, pack)
    group = result.diagnostics["rules"]["KB-NET-004"]["groups"][0]
    assert group["metrics"]["count"] == 1 and group["metrics"]["unresolved"] is False
    assert group["metrics"]["uplinks_left"] == 1 and group["metrics"]["uplinks_left_basis"] == "采集时同组上联的链路状态"
    assert group["priority"] == "P3"
    assert id(samples[0]) in result.event_claims["NET-DEEP-001"] and result.log_claims["NET-DEEP-001"]
    assert all("KB-" not in item.model_dump_json() for item in result.findings)


def test_flash_floor_and_collector_noise_do_not_trigger_legacy_latency():
    dataset = fixture_dataset()
    stamp = END - timedelta(hours=1)
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkernel")
    for index in range(10):
        text = "Device naa.abc performance has deteriorated. I/O latency increased from average value of 1 microseconds to 1000 microseconds"
        stream.feed(f"{(stamp + timedelta(seconds=index)).isoformat()} {text}", index + 1)
    own = END - timedelta(minutes=2)
    stream.feed(
        f"{own.isoformat()} VStackLens NFS volume demo performance has deteriorated. I/O latency increased from average value of 1(us) to 60000(us)", 11,
    )
    dataset.records = [
        log_record(HOST, "vmkernel", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture"),
        record(dataset, HOST, "inventory", {"devices": [{"aliases": ["naa.abc"], "media_ssd": True, "device_is_vsan": False}]},
               selector={"inventory_kind": "knowledge_host"}),
    ]
    result = DeepAnalyzer().analyze(dataset)
    assert not [finding for finding in result.findings if finding.rule_id in {"knowledge.sto-001", "knowledge.sto-002", "STO-LOG-001"}]
    diag = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.knowledge_rules")
    assert diag["rules"]["KB-STO-002"]["groups"][0]["status"] == "below_threshold_or_excluded"
    assert diag["excluded_counts"]["collector_activity"] == 1


def test_config_supersedes_and_standard_health_overlap_stay_in_correct_views():
    dataset = fixture_dataset()
    dataset.records = [
        record(dataset, HOST, "inventory", {"version": "8.0.3"}, selector={"inventory_kind": "knowledge_host"}),
        record(dataset, HOST, "hardware", {"devices": [{
            "driver_name": "i40en", "driver_version": "2.9.2.0", "firmware_version": "6.50", "physical_nic": "vmnic4",
        }]}, rule="HARD-DEEP-002"),
        record(dataset, CLUSTER, "vsan_health", {"status": "ok", "checks": [{"name": "vSAN OBJECT HEALTH", "status": "red"}]}),
    ]
    result = evaluate_knowledge(dataset, [])
    rules = result.diagnostics["rules"]
    assert rules["KB-NET-003"]["groups"][0]["status"] == "superseded"
    assert rules["KB-NET-015"]["groups"][0]["status"] == "matched"
    assert any(group["status"] == "standard_overlap" for rid, row in rules.items() if rid.startswith("KB-VSAN-") for group in row["groups"])
    assert not any("vsan" in finding.rule_id for finding in result.findings)


def test_storage_grading_excludes_old_peak_and_preserves_each_host_grade():
    from vstacklens.deep.log_signals import decode_log_signals

    dataset = fixture_dataset()
    datastore = DeepEntity(type="Datastore", stable_id="fixture-shared", display_ref="共享存储")
    second = DeepEntity(type="HostSystem", stable_id="fixture-esxi-second", display_ref="另一台主机")
    dataset.records = [record(dataset, datastore, "config", {"datastore_type": "nfs"})]
    pack = load_knowledge_pack()
    for host, rows in [
        (HOST, [(END - timedelta(days=32), 333_000), *[(END - timedelta(hours=i), 11_000) for i in range(1, 11)]]),
        (second, [(END - timedelta(hours=i), 51_000) for i in (2, 3, 4)]),
    ]:
        stream = LogStream(knowledge=pack, category="vmkernel")
        for number, (stamp, value) in enumerate(rows, 1):
            prefix = f"{stamp.isoformat()} NFS volume 共享存储 performance has deteriorated."
            stream.feed(f"{prefix} I/O latency increased from average value of 0(us) to {value}(us)", number)
        dataset.records.append(log_record(
            host, "vmkernel", dataset.dataset_id, END.isoformat(), {**stream.finish(), "read_complete": True}, "fixture",
        ))
    hardcoded, _ = decode_log_signals(dataset.model_copy(deep=True))
    assert sum(item.value["count"] for item in hardcoded) == 13
    assert max(item.value["peak_latency_ms"] for item in hardcoded) == 51

    result = DeepAnalyzer().analyze(dataset)
    graded = {item.display_priority: item for item in result.report.findings if item.rule_id == "knowledge.sto-001"}
    assert set(graded) == {"P2", "P3"}
    assert all(item.occurrences[0].entity.stable_id == datastore.stable_id for item in graded.values())
    assert graded["P2"].occurrences[0].host == HOST and "10 次" in graded["P2"].fact and "11.0 毫秒" in graded["P2"].fact
    assert graded["P3"].occurrences[0].host == second and "3 次" in graded["P3"].fact and "51.0 毫秒" in graded["P3"].fact
    diag = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.knowledge_rules")
    assert {row["priority"] for row in diag["rules"]["KB-STO-001"]["groups"]} == {"P2", "P3"}
    assert any(row["count"] == 1 and row["reason"] == "older_record" for row in diag["historical_window"]["earlier_and_ungraded"])


def test_nfs_has_independent_rolling_window_grades_and_recovered_storage():
    dataset = fixture_dataset()
    current = END - timedelta(hours=2)
    store_names = [
        ("连续延迟", [current + timedelta(minutes=index * 7) for index in range(10)], 11_000),
        ("分散延迟", [current - timedelta(hours=index * 25) for index in range(3)], 12_600),
        ("已恢复存储", [current - timedelta(days=8, hours=index) for index in range(10)], 47_100),
        ("不足门槛", [current], 100_000),
    ]
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkwarning")
    lines = []
    for name, stamps, delay in store_names:
        for stamp in stamps:
            lines.append(f"{stamp.isoformat()} NFS volume {name} average I/O latency {delay}(us)")
    for index, line in enumerate(sorted(lines), 1):
        stream.feed(line, index)
    dataset.records = [log_record(HOST, "vmkwarning", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture")]
    result = DeepAnalyzer().analyze(dataset)
    cards = {item.display_priority: item for item in result.report.findings if item.rule_id == "knowledge.sto-001"}
    assert set(cards) == {"P2", "P3"}
    assert cards["P2"].occurrences[0].object_name == "连续延迟" and cards["P2"].occurrences[0].detail.endswith("10 次")
    assert cards["P3"].occurrences[0].object_name == "分散延迟" and cards["P3"].occurrences[0].detail.endswith("1 次")
    [old] = [item for item in result.report.historical_attention if item.rule_id == "knowledge.sto-001"]
    assert old.occurrences[0].object_name == "已恢复存储" and old.display_priority is None


def test_old_event_is_available_for_review_without_contributing_to_a_grade():
    dataset = fixture_dataset()
    older = END - timedelta(days=31)
    dataset.raw_events = [{
        "timestamp": older.isoformat(), "event_type": "esx.problem.vob.vsan.lsom.diskunhealthy", "event_key": 1,
        "message": "vSAN device naa.abc", "objects": [{"type": "HostSystem", "id": HOST.stable_id, "name": HOST.display_ref}],
    }]
    result = DeepAnalyzer().analyze(dataset)
    assert not any(item.rule_id == "knowledge.vsan-001" for item in result.findings)
    window = next(row for row in result.diagnostic.collection_log if row["action"] == "analysis.event_history_window")
    assert window["earlier_and_ungraded"][0]["example_pointer"] == "events/raw_event.ndjson#L1"
