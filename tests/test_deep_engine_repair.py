from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace as NS
import ssl
import time
from datetime import UTC, datetime

import pytest

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import (
    CapabilityMatrix, DatasetRecord, DeepDataset, DeepEntity, DeepResultStatus, DeepSource, DeepWindow,
)
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.interfaces import DeepCollectionPolicy
from vstacklens.deep.log_collection import FairLogBudgets
from vstacklens.deep.dataset import DeepDatasetWriter
from vstacklens.deep.event_collection import raw_event_records
from vstacklens.deep.logs import validate_log_event_references
from vstacklens.deep.logs import log_category_for_descriptor
from vstacklens.deep.event_rules import matches_event
from vstacklens.deep.policies import default_threshold_registry


@pytest.fixture
def isolated_collector(monkeypatch):
    """Exercise collect orchestration without opening any real connection."""
    from pyVim import connect

    content = NS(about=NS(apiVersion="8.0", version="8.0", build="test"))
    content.taskManager = NS(recentTask=[])
    service = NS(RetrieveContent=lambda: content)
    monkeypatch.setattr(connect, "SmartConnect", lambda **_kwargs: service)
    monkeypatch.setattr(connect, "Disconnect", lambda _service: None)
    collector = PyVmomiDeepCollector("fixture-vcenter", "fixture-user", "fixture-password")
    collector._view = lambda *_args: []
    methods = (
        "_certificate_records", "_snapshot_records", "_cluster_drift_records",
        "_vm_hidden_risk_records", "_guest_os_support_records", "_cluster_hidden_risk_records",
        "_storage_hidden_risk_records", "_datastore_access_records",
        "_storage_policy_compliance_records", "_network_hidden_risk_records",
        "_thin_provision_records", "_capacity_trend_records", "_lifecycle_records",
        "_hardware_sensor_records", "_hardware_component_records",
        "_hardware_compatibility_records", "_vsan_records", "_vsan_performance_records",
        "_history_records", "_collect_daily_perf",
    )
    for name in methods:
        monkeypatch.setattr(collector, name, lambda *_args, **_kwargs: [])
    monkeypatch.setattr(collector, "_bounded_events", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(collector, "_collect_vsan_management_inventory", lambda *_args: {
        "status": "not_applicable", "clusters": {},
    })
    monkeypatch.setattr(collector, "_collect_vsan_performance", lambda *_args, **_kwargs: {
        "status": "not_applicable",
    })
    monkeypatch.setattr(collector, "_collect_historical_logs", lambda *_args, **_kwargs: (
        [], {"action": "logs.history", "status": "ok"},
    ))
    monkeypatch.setattr(collector, "_collect_enhanced_perf_records", lambda *_args, **_kwargs: ([], []))
    monkeypatch.setattr(collector, "_probe_capabilities", lambda *_args, **_kwargs: CapabilityMatrix(
        probed_at_utc="2026-11-05T00:00:00Z",
    ))
    fixture = Path(__file__).parent / "fixtures/deep_dataset_trend.json"
    preserved = DeepDataset.from_json(fixture).records[0].model_copy(deep=True)
    preserved.record_id = "already-collected"
    monkeypatch.setattr(collector, "_snapshot_records", lambda *_args: [preserved])
    return collector, content


def test_task_decoding_failure_keeps_completed_collection(isolated_collector):
    collector, content = isolated_collector

    class BrokenTask:
        @property
        def info(self):
            raise KeyError("ContentLibrary")

    content.taskManager.recentTask = [BrokenTask(), NS(info=NS(state="success"))]
    dataset = collector.collect()
    task_log = next(x for x in dataset.collection_log if x["action"] == "task.history")

    assert any(x.record_id == "already-collected" for x in dataset.records)
    assert task_log["status"] == "partial"
    assert task_log["skipped_count"] == 1
    assert task_log["parsed_count"] == 1
    task = next(x for x in dataset.records if x.record_id == "task-history-recent")
    assert task.window.completeness == 0
    analysis = DeepAnalyzer().analyze(dataset)
    result = next(x for x in analysis.rule_results if x.rule_id == "TASK-DEEP-001")
    assert result.status != DeepResultStatus.PASS


@pytest.mark.parametrize("outcome", ["recovers", "persistent", "cancelled"])
def test_event_memory_stop_preserves_rows_and_rechecks_later_steps(isolated_collector, monkeypatch, outcome):
    from vstacklens.deep import pyvmomi_collector as collector_module

    collector, _ = isolated_collector
    state = {"high": False, "cancel": False}
    ran = []

    class Monitor:
        def __init__(self, *_args, **_kwargs):
            pass

        def start(self):
            pass

        def refresh_rss(self):
            if outcome != "persistent":
                state["high"] = False

        def latest_sample(self):
            return {"status": "ok", "rss_bytes": (800 if state["high"] else 64) * 2**20}

        def stop(self):
            return {"status": "limited"}

    def history(_content, _policy, *, should_stop):
        state["high"] = True
        assert should_stop() == "memory_limit_exceeded"
        if outcome == "cancelled":
            state["cancel"] = True
        else:
            state["high"] = outcome == "persistent"
            assert should_stop() == "memory_limit_exceeded"
        return [NS(key=7, createdTime=datetime.now(UTC), fullFormattedMessage="fixture")]

    def logs(*_args, **_kwargs):
        ran.append("logs")
        return [], {"action": "logs.history", "status": "ok"}

    monkeypatch.setattr(collector_module, "LocalResourceMonitor", Monitor)
    monkeypatch.setattr(collector, "cancel_requested", lambda: state["cancel"])
    monkeypatch.setattr(collector, "_bounded_events", history)
    monkeypatch.setattr(collector, "_collect_historical_logs", logs)
    monkeypatch.setattr(collector, "_task_history_records", lambda *_args, **_kwargs: ran.append("tasks") or [])
    monkeypatch.setattr(collector, "_collect_daily_perf", lambda *_args, **_kwargs: ran.append("perf") or [])
    dataset = collector.collect()
    actions = {item["action"]: item for item in dataset.collection_log}

    assert [event["event_key"] for event in dataset.raw_events] == [7]
    assert actions["event.history"]["status"] == "partial"
    assert actions["event.history"]["reason"] == ("cancelled" if outcome == "cancelled" else "memory_limit_exceeded")
    if outcome == "recovers":
        assert ran == ["logs", "tasks", "perf"]
        assert actions["performance.daily"]["status"] == "ok"
    else:
        assert not ran
        reason = "cancelled" if outcome == "cancelled" else "memory_limit_exceeded"
        assert all(actions[step]["reason"] == reason for step in ("task.history", "capability.probe", "performance.daily"))
        assert actions["logs.history"]["status"].startswith("skipped")


@pytest.mark.parametrize(("method", "action"), [
    ("_bounded_events", "event.history"),
    ("_history_records", "event.normalize"),
    ("_collect_historical_logs", "logs.history"),
    ("_collect_daily_perf", "performance.daily"),
    ("_collect_enhanced_perf_records", "performance.enhanced"),
    ("_collect_vsan_management_inventory", "vsan.management"),
    ("_collect_vsan_performance", "vsan.performance"),
    ("_hardware_sensor_records", "hardware.sensors"),
])
def test_read_step_failure_returns_partial_dataset(isolated_collector, monkeypatch, method, action):
    collector, _content = isolated_collector

    def failed(*_args, **_kwargs):
        raise RuntimeError("simulated SDK decoding failure")

    monkeypatch.setattr(collector, method, failed)
    dataset = collector.collect()

    assert any(x.record_id == "already-collected" for x in dataset.records)
    assert any(
        x["action"] == action and x.get("failure_details")
        for x in dataset.collection_log
    )
    assert any(x["action"] == "resource.usage" for x in dataset.collection_log)


@pytest.mark.parametrize("supports_version", [True, False])
def test_vsan_performance_receives_unverified_context(monkeypatch, supports_version):
    import vsanapiutils

    contexts = []

    def current(stub, context=None, version=None):
        contexts.append(context)
        return {"vsan-performance-manager": NS(
            VsanPerfGetSupportedEntityTypes=lambda **_kwargs: [],
        )}

    def legacy(stub, context=None):
        return current(stub, context)

    monkeypatch.setattr(vsanapiutils, "GetVsanVcMos", current if supports_version else legacy)
    cluster = NS(datastore=[NS(summary=NS(type="vsan"))])
    PyVmomiDeepCollector("fixture", "user", "password")._collect_vsan_performance(
        NS(_stub=object()), [cluster],
    )

    assert len(contexts) == 1
    assert contexts[0].verify_mode == ssl.CERT_NONE
    assert contexts[0].check_hostname is False


def test_certificate_metadata_probe_uses_shared_tls_policy(monkeypatch):
    from vstacklens.deep import pyvmomi_collector as module

    calls = []

    class Channel:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def getpeercert(self, binary_form=False):
            assert binary_form
            return b"certificate"

    class Context:
        def wrap_socket(self, connection, server_hostname):
            calls.append(server_hostname)
            return Channel()

    monkeypatch.setattr(module.socket, "create_connection", lambda *_args, **_kwargs: Channel())
    monkeypatch.setattr(module.tls_policy, "create_ssl_context", lambda: Context())
    monkeypatch.setattr(module.ssl, "DER_cert_to_PEM_cert", lambda _value: "certificate")
    monkeypatch.setattr(module.ssl._ssl, "_test_decode_cert", lambda _path: {
        "notAfter": "Nov  5 00:00:00 2030 GMT",
    })
    result = PyVmomiDeepCollector("fixture", "user", "password")._probe_host_tls_not_after(
        NS(name="fixture-host", config=NS(network=NS(vnic=[]))),
    )
    assert result.year == 2030
    assert calls == ["fixture-host"]


def test_log_budget_reserves_each_host_and_reuses_unused_share():
    parent = {"max_bytes": 100, "used_bytes": 0, "probe_bytes": 0}
    pool = FairLogBudgets(parent, 5)
    allocations = []
    for used in (0, 40, 20, 20, 20):
        child = pool.take()
        allocations.append(child["max_bytes"])
        assert child["max_bytes"] >= used
        child["used_bytes"] = used
        pool.settle(child)
    assert allocations == [20, 40, 20, 20, 20]
    assert parent["used_bytes"] == 100


def test_five_hosts_keep_primary_log_quota_when_first_hosts_are_large(monkeypatch):
    class Manager:
        def QueryDescriptions(self, host=None):
            return [NS(key="vmkernel", fileName="vmkernel.log")] if host is not None else []

        def BrowseDiagnosticLog(self, key, start, lines, host=None):
            values = [
                f"2026-11-05T00:00:00Z warning storage latency row {number}"
                for number in range(start, start + lines)
            ]
            return NS(lineStart=start, lineEnd=start + len(values) - 1, lineText=values)

    collector = PyVmomiDeepCollector("fixture", "user", "password")
    collector._collection_started_at = time.perf_counter()
    hosts = [NS(name=f"host-{number}", _moId=f"host-{number}") for number in range(5)]
    policy = DeepCollectionPolicy(
        max_log_total_bytes=25_600, max_log_primary_bytes=25_600, max_log_fallback_bytes=0,
    )
    records, log = collector._collect_historical_logs_legacy(
        NS(diagnosticManager=Manager()), hosts, "quota-dataset", "2026-11-05T01:00:00Z", policy, [],
    )
    primary = [
        record for record in records
        if record.source.api == "vim.DiagnosticManager.BrowseDiagnosticLog"
        and record.selector["category"] == "vmkernel"
    ]
    assert len(primary) == 5
    assert all(record.window.sample_count > 0 for record in primary)
    assert log["source_primary_log_bytes_read"] <= 25_600


def test_streamed_log_selection_keeps_signals_and_unknown_time_only():
    rows = [
        "2026-11-04T00:00:00Z info normal operation",
        "2026-11-04T00:01:00Z warning NFS performance has deteriorated",
        "2026-11-04T00:02:00Z error Lost connection to the server",
        "continuation without a timestamp",
    ]

    class Manager:
        def BrowseDiagnosticLog(self, key, start, lines):
            if start > len(rows):
                return NS(lineStart=0, lineEnd=len(rows), lineText=[])
            part = rows[max(0, start - 1):start - 1 + lines]
            return NS(lineStart=start, lineEnd=start + len(part) - 1, lineText=part)

    collector = PyVmomiDeepCollector("fixture", "user", "password")
    collector._collection_started_at = time.perf_counter()
    result = collector._browse_diagnostic_log_window_pages(
        Manager(), None, "vmkernel",
        cutoff_utc=datetime(2026, 11, 1, tzinfo=UTC),
        max_file_bytes=1024 * 1024, remaining_total_bytes=1024 * 1024,
        budget_seconds=30, resource_guard=None, select_signals=True,
    )
    assert result["lines"] == rows[1:]
    assert result["source_line_numbers"] == [2, 3, 4]
    assert result["ordinary_line_count"] == 1
    assert result["window_start"] == "2026-11-04T00:00:00Z"
    assert result["source_bytes_read"] > result["retained_bytes"]


def test_missing_host_credentials_are_explicit_data_gap():
    collector = PyVmomiDeepCollector("fixture", "user", "password")
    records, _attempts = collector._collect_direct_esxi_log_fallback(
        [NS(name="host-a", _moId="host-a")], [], "dataset", "2026-11-05T00:00:00Z",
        DeepCollectionPolicy(), file_budget={"max_files": 64, "attempted": 0},
        byte_budget={"max_bytes": 1000, "used_bytes": 0, "probe_bytes": 0},
        max_file_bytes=1000, resource_guard=None,
    )
    assert records
    assert all(record.value["status"] == "credentials_required" for record in records)


def test_event_query_filters_on_server_and_prioritizes_recent_page():
    captured = {}
    events = [
        NS(key=index, createdTime=datetime(2026, 11, index, tzinfo=UTC),
           fullFormattedMessage=f"event-{index}")
        for index in range(1, 6)
    ]

    class History:
        latestPage = [events[2], events[4], events[3]]

        def SetCollectorPageSize(self, count):
            captured["size"] = count

        def ResetCollector(self):
            captured["reset"] = True

        def ReadPrevious(self, count):
            return [events[1], events[0]][:count]

        def DestroyCollector(self):
            captured["destroyed"] = True

    def create(spec):
        captured["spec"] = spec
        return History()

    collector = PyVmomiDeepCollector("fixture", "user", "password")
    result = collector._bounded_events(
        NS(eventManager=NS(CreateCollectorForEvents=create)),
        DeepCollectionPolicy(max_history_records=4),
    )
    assert [item.key for item in result] == [5, 4, 3, 2]
    assert "AlarmStatusChangedEvent" in captured["spec"].eventTypeId
    assert "VmFailedMigrateEvent" in captured["spec"].eventTypeId
    assert captured["reset"] and captured["destroyed"]
    assert collector._event_query_meta["actual_end"] == "2026-11-05T00:00:00Z"
    assert collector._event_query_meta["actual_start"] == "2026-11-02T00:00:00Z"
    assert collector._event_query_meta["degraded"] is True


def test_raw_event_export_is_bounded_and_old_dataset_still_loads(tmp_path):
    import json
    from vstacklens.deep.contracts import DeepEntity

    host = DeepEntity(type="HostSystem", stable_id="stable-host", display_ref="host-a")
    event = NS(
        key=77, createdTime=datetime(2026, 11, 5, tzinfo=UTC),
        host=NS(host=NS(_moId="host-a"), name="host-a"),
        eventTypeId="esx.problem.net.vmnic.linkstate.down", fullFormattedMessage="x" * 700,
    )
    raw = raw_event_records([event, event], 1, {"host-a": host})
    assert len(raw) == 1 and len(raw[0]["message"]) == 500
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    assert dataset.raw_events == []
    dataset.raw_events = raw
    DeepDatasetWriter().write(dataset, tmp_path / "portable")
    rows = (tmp_path / "portable/events/raw_event.ndjson").read_text(encoding="utf-8").splitlines()
    assert json.loads(rows[0])["objects"][0]["id"] == host.stable_id
    assert DeepDataset.model_validate(
        {key: value for key, value in dataset.model_dump().items() if key != "raw_events"}
    ).raw_events == []


def test_log_descriptor_audit_keeps_names_and_finds_vsan_component_alias():
    descriptors = [NS(key=f"other-{i}", fileName=f"/var/log/other-{i}.log") for i in range(40)]
    descriptors.append(NS(key="clomd", fileName="/var/log/clomd.log", creator="storage"))

    class Manager:
        def QueryDescriptions(self, host=None):
            return descriptors

        def BrowseDiagnosticLog(self, **_kwargs):
            return NS(lineStart=1, lineEnd=0, lineText=[])

    from vstacklens.deep.contracts import DeepEntity
    collector = PyVmomiDeepCollector("fixture", "user", "password")
    records, attempts, _ = collector._read_diagnostic_log_scope(
        Manager(), NS(name="host-a"), DeepEntity(type="HostSystem", stable_id="host-a"),
        ("vsan",), "dataset", "2026-11-05T00:00:00Z",
    )
    assert log_category_for_descriptor(descriptors[-1], scope="host") == "vsan"
    assert attempts[0]["reported_descriptor_count"] == 41
    assert attempts[0]["descriptors"][-1]["key"] == "clomd"
    assert records[0].value["status"] == "empty"


def real_event_fixture():
    import json
    return json.loads(
        (Path(__file__).parent / "fixtures/deep_real_engine_events.json").read_text(encoding="utf-8")
    )


def event_dataset(samples, rule_id="CL-DEEP-007"):
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.manifest.created_at_utc = real_event_fixture()["collected_at"]
    entity = DeepEntity(type="VirtualMachine", stable_id="sample-vm", display_ref="样例虚拟机")
    dataset.records = [DatasetRecord(
        record_id="saved-events", dataset_id=dataset.dataset_id, kind="event", entity=entity,
        collected_at_utc=dataset.manifest.created_at_utc,
        source=DeepSource(api="EventManager.QueryEvents"),
        selector={"rule_id": rule_id},
        window=DeepWindow(
            start=dataset.manifest.created_at_utc, end=dataset.manifest.created_at_utc,
            sample_count=len(samples),
        ),
        value=len(samples), finding=True, raw_pointer="events/event.ndjson#saved-events",
        metadata={"rule_id": rule_id, "event_samples": samples},
    )]
    return dataset


def test_saved_real_noise_is_not_reported_as_ha_drs_or_storage_failure():
    fixture = real_event_fixture()
    assert not matches_event("CL-DEEP-002", fixture["noise"]["ha_protected"])
    assert not matches_event("CL-DEEP-002", fixture["noise"]["ha_green"])
    assert not matches_event("CL-DEEP-003", fixture["noise"]["normal_drs"])
    assert not matches_event("STO-DEEP-002", fixture["noise"]["vmfs_configuration"])
    dataset = event_dataset(list(fixture["noise"].values()))
    rules = tuple(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id in {
        "CL-DEEP-002", "CL-DEEP-003", "STO-DEEP-002", "HIST-DEEP-001",
    })
    result = DeepAnalyzer().analyze(dataset, rules=rules, thresholds=default_threshold_registry())
    assert result.findings == []
    assert all(rule.status != DeepResultStatus.PASS for rule in result.rule_results)


def test_generic_task_event_requires_failure_evidence_before_grading_migration():
    event = {"event_type": "vim.event.TaskEvent", "message": "Task: Migrate virtual machine"}
    assert not matches_event("COMPUTE-DEEP-001", event)
    assert matches_event("COMPUTE-DEEP-001", {**event, "message": "vMotion migration failed on the destination"})
    assert matches_event("COMPUTE-DEEP-001", {"event_type": "vim.event.VmFailedMigrateEvent", "message": ""})
    assert matches_event("COMPUTE-DEEP-001", {**event, "message": "Task: Power on virtual machine failed"})
    assert not matches_event("COMPUTE-DEEP-001", {
        "event_type": "esx.audit.host.poweroff.reason.unavailable", "message": "Failed to determine the host power-off reason",
    })


def test_saved_real_alarm_flips_create_historical_attention_after_seven_days():
    samples = real_event_fixture()["alarm_flips"]
    dataset = event_dataset(samples)
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == "CL-DEEP-010")
    result = DeepAnalyzer().analyze(
        dataset, rules=(rule,), thresholds=default_threshold_registry(),
    )
    assert not result.findings
    [finding] = result.report.historical_attention
    assert finding.display_priority is None and finding.still_present is False
    assert len(finding.entities) == 1
    record = next(row for row in result.supplemental_records if row.metadata["rule_id"] == rule.rule_id)
    assert record.value["change_count"] == len(samples) == 20
    assert record.metadata["coverage_complete"] is False
