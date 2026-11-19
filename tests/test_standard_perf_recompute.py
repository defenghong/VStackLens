"""Offline synthetic SDK inputs and independent expectations, never live data."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest


TOOLS = Path(__file__).with_name("fixtures") / "standard_frozen"


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = load_tool("verify_perf")
probe_module = load_tool("perf_probe")
END = datetime(2026, 10, 22, 1, 0, tzinfo=timezone.utc)
START = END - timedelta(hours=1)
ENTITY = {"object_type": "HostSystem", "moid": "host-1", "server_guid": "vc-A",
          "endpoint_host": "lab.example:443", "service_path": "/sdk"}


def case(canonical="cpu_usage_avg", raw=(3000, 4000, 5000), *, unit="percent", stats="rate",
         name="cpu.usage.average", production=40.0, instance="", minimum=3, intervals=None):
    sample_info = [{"timestamp": (END - timedelta(minutes=15 - index * 5)).isoformat(),
                    "interval": (intervals or [300] * len(raw))[index]} for index in range(len(raw))]
    metric = {"metric_id": 2, "sampler_id": 1, "method": "metric", "canonical_metric": canonical,
              "entity": dict(ENTITY), "query_ids": [3], "window_minutes": 60,
              "minimum_samples": minimum, "production_value": production, "error_type": None}
    query = {"query_id": 3, "specs": [{"entity": dict(ENTITY), "metric_ids": [{"counter_id": 1, "instance": instance}],
              "start_time": START.isoformat(), "end_time": END.isoformat(), "interval_id": 300}],
             "error_type": None, "response": [{"entity": dict(ENTITY), "sample_info": sample_info,
                        "series": [{"counter_id": 1, "instance": instance, "values": list(raw)}]}]}
    catalog = {1: {"counter_id": 1, "name": name, "unit": unit, "stats_type": stats,
                   "rollup_type": name.rsplit(".", 1)[-1]}}
    return metric, query, catalog


@pytest.mark.parametrize("canonical,raw,unit,stats,name,production,expected", [
    ("cpu_usage_avg", (3000, 4000, 5000), "percent", "rate", "cpu.usage.average", 40, 40),
    ("memory_usage_avg", (1000, 2000, 3000), "percent", "absolute", "mem.usage.average", 20, 20),
    ("cluster_cpu_usage_avg", (0, 0, 0), "percent", "rate", "cpu.usage.average", 0, 0),
    ("cpu_ready_percent", (3000, 6000, 0), "millisecond", "delta", "cpu.ready.summation", 1, 1),
    ("swap_or_balloon_mb", (1024, 2048, 3072), "kiloBytes", "absolute", "mem.swapped.average", 2, 2),
    ("latency_avg_ms", (1, 2, 3), "millisecond", "absolute", "datastore.totalReadLatency.average", 2, 2),
    ("pnic_error_count", (0, 2, 3), "number", "delta", "net.errorsRx.summation", 5, 5),
])
def test_independent_fixed_sample_arithmetic(canonical, raw, unit, stats, name, production, expected):
    metric, query, counters = case(canonical, raw, unit=unit, stats=stats, name=name, production=production)
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] == "pass"
    assert result["independent_recomputed"] == expected
    assert result["legacy_equivalence"] == "pass"


def test_small_fixed_point_percent_is_detected_as_existing_defect():
    metric, query, counters = case(raw=(50, 50, 50), production=50)
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["legacy_equivalence"] == "pass"
    assert result["independent_recomputed"] == 0.5
    assert result["source_semantics"] == "fail"
    assert "source_unit_or_sample_recompute_mismatch" in result["defects"]


def test_negative_sample_cannot_become_zero_or_satisfy_temporal_minimum():
    metric, query, counters = case("pnic_error_count", (0, -1, 0), unit="number", stats="delta",
                                    name="net.errorsRx.summation", production=0)
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["legacy_equivalence"] == "pass"
    assert result["independent_recomputed"] is None
    assert result["source_semantics"] == "fail"
    assert result["invalid_samples"][0]["raw"] == -1
    assert "insufficient_valid_samples_exposed_as_value" in result["defects"]


def test_pooled_counters_cannot_fabricate_temporal_sample_count():
    metric, query, counters = case("latency_avg_ms", (2, 4), unit="millisecond", stats="absolute",
                                    name="datastore.totalReadLatency.average", production=3)
    counters[2] = {**counters[1], "counter_id": 2, "name": "datastore.totalWriteLatency.average"}
    query["response"][0]["series"].append({"counter_id": 2, "instance": "", "values": [2, 4]})
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["raw_values"] == 4
    assert result["legacy_equivalence"] == "pass"
    assert result["source_semantics"] == "unverified"
    assert "pooled_minimum_passes_but_per_series_minimum_unspecified" in result["evidence_limits"]


@pytest.mark.parametrize("fault", ["NoPermission", "TimeoutError"])
def test_query_fault_fallback_retains_actual_window_and_unavailable(fault):
    metric, query, counters = case(raw=(), production=None)
    query["error_type"] = fault
    query["response"] = []
    fallback = {**query, "query_id": 4, "error_type": None,
                "specs": [{**query["specs"][0], "metric_ids": [{"counter_id": 1, "instance": "*"}]}]}
    metric["query_ids"].append(4)
    result = verify.recompute_metric(metric, {3: query, 4: fallback}, counters)
    assert result["source_semantics"] == "pass"
    assert result["production_value"] is None
    assert result["query_error_types"] == [fault]
    fallback["specs"][0]["start_time"] = (START + timedelta(minutes=1)).isoformat()
    result = verify.recompute_metric(metric, {3: query, 4: fallback}, counters)
    assert result["source_semantics"] == "fail"
    assert "fallback_window_mismatch" in result["defects"]


@pytest.mark.parametrize("defect", ["short_sample_info", "outside_window", "zero_interval", "wrong_vcenter_same_moid"])
def test_alignment_interval_time_and_scope_defects_are_not_ignored(defect):
    metric, query, counters = case()
    response = query["response"][0]
    if defect == "short_sample_info":
        response["sample_info"].pop()
    elif defect == "outside_window":
        response["sample_info"][0]["timestamp"] = (START - timedelta(seconds=1)).isoformat()
    elif defect == "zero_interval":
        response["sample_info"][0]["interval"] = 0
    else:
        response["entity"]["server_guid"] = "vc-B"
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] == "fail"
    assert result["invalid_samples"]


def test_counter_unit_mismatch_requires_review_even_when_numeric_result_matches():
    metric, query, counters = case()
    counters[1]["unit"] = "number"
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] != "pass"
    assert "counter_metadata_missing_or_unexpected" in result["evidence_limits"]


def test_memory_percent_requires_absolute_statstype_and_rejects_rate():
    # perfCounter defines mem.usage.average as percent/absolute/average;
    # CPU usage is percent/rate/average. Sharing a unit does not share StatsType.
    metric, query, counters = case("memory_usage_avg", (1000, 2000, 3000), unit="percent", stats="absolute",
                                    name="mem.usage.average", production=20)
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] == "pass"
    assert result["independent_recomputed"] == 20
    counters[1]["stats_type"] = "rate"
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] == "unverified"
    assert "counter_metadata_missing_or_unexpected" in result["evidence_limits"]


@pytest.mark.parametrize("raw,expected", [(0, 0), (1, 0.01), (50, 0.5), (100, 1), (200, 2)])
def test_source_percent_boundaries_use_counter_unit_not_value_size(raw, expected):
    metric, query, counters = case(raw=(raw,), production=expected, minimum=1)
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["independent_recomputed"] == expected
    assert result["source_semantics"] == "pass"


@pytest.mark.parametrize("bad", [-1, "nan", "inf", {"invalid_numeric_type": "str"}])
def test_rejected_invalid_sample_is_retained_without_corrupting_valid_recompute(bad):
    metric, query, counters = case(raw=(3000, 4000, 5000, bad), production=40)
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] == "pass"
    assert result["valid_values"] == 3
    assert result["invalid_samples"][0]["raw"] == bad


@pytest.mark.parametrize("boundary,expected", [("start", None), ("end", 30)])
def test_actual_query_window_start_is_exclusive_and_end_is_inclusive(boundary, expected):
    metric, query, counters = case(raw=(3000,), production=expected, minimum=1)
    query["response"][0]["sample_info"][0]["timestamp"] = (START if boundary == "start" else END).isoformat()
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["independent_recomputed"] == expected
    assert result["source_semantics"] == "pass"


@pytest.mark.parametrize("interval", [True, 300.5])
def test_noninteger_interval_cannot_count_as_real_sample(interval):
    metric, query, counters = case(raw=(3000,), production=None, minimum=1)
    query["response"][0]["sample_info"][0]["interval"] = interval
    result = verify.recompute_metric(metric, {3: query}, counters)
    assert result["source_semantics"] == "pass"
    assert result["valid_values"] == 0
    assert result["invalid_samples"][0]["reasons"] == ["invalid_sample_interval"]


def test_rule_and_inventory_bindings_preserve_none_and_status():
    metric, query, counters = case(raw=(), production=None)
    events = [{"event": "counter_catalog", "sampler_id": 1, "counters": list(counters.values())},
              {"event": "query_start", **query}, {"event": "metric", **metric},
              {"event": "inventory", "objects": [{"object_type": "HostSystem", "object_key": "host-1",
                                                   "metric_values": {"cpu_usage_avg": None}}]},
              {"event": "rule_input", "rule_id": "CPU", "object_type": "HostSystem", "object_key": "host-1",
               "metric_values": {"cpu_usage_avg": None}, "result_status": "unavailable", "data_quality": "missing"},
              {"event": "probe_end"}]
    result = verify.verify_events(events)
    assert result["status"] == "pass"
    assert result["inventory_bindings"][0]["inventory_value"] is None
    assert result["rule_bindings"][0]["result_status"] == "unavailable"
    events[-2].update(observed_metric="cpu_usage_avg", observed_value="None", sampling={"window_minutes": 60, "minimum_samples": 3})
    assert verify.verify_events(events)["status"] == "pass"
    events[-2]["observed_value"] = "0"
    assert verify.verify_events(events)["status"] == "fail"
    events[-2]["observed_value"] = "None"
    events[-2]["sampling"]["window_minutes"] = 15
    assert verify.verify_events(events)["status"] == "fail"
    events[-2]["sampling"]["window_minutes"] = 60
    events[-2]["result_status"] = "passed"
    assert verify.verify_events(events)["status"] == "fail"


def test_probe_intercepts_actual_sdk_spec_without_extra_remote_reads(tmp_path):
    from pyVmomi import vim
    from vstacklens.collection.collection_plan import CollectionPlan, PerformanceMetricRequest
    from vstacklens.collection import pyvmomi_collector as module

    class NoPermission(Exception):
        pass

    class Manager:
        def __init__(self):
            self.counter_reads = 0
            self.calls = []

        @property
        def perfCounter(self):
            self.counter_reads += 1
            return [NS(key=1, groupInfo=NS(key="cpu"), nameInfo=NS(key="usage"), rollupType="average",
                       unitInfo=NS(key="percent"), statsType="rate")]

        def QueryPerf(self, *, querySpec):
            self.calls.append(querySpec)
            if querySpec[0].metricId[0].instance == "":
                raise NoPermission("synthetic-secret-that-must-not-be-recorded")
            end = querySpec[0].endTime
            return [NS(entity=querySpec[0].entity,
                       sampleInfo=[NS(timestamp=end-timedelta(minutes=15-index*5), interval=300) for index in range(3)],
                       value=[NS(id=NS(counterId=1, instance="0"), value=[3000, 4000, 5000])])]

    manager = Manager()
    content = NS(perfManager=manager, password="synthetic-secret-that-must-not-be-recorded")
    entity = vim.HostSystem("host-1", NS(host="lab.example:443", path="/sdk"), serverGuid="vc-A")
    plan = CollectionPlan(performance_metrics=[PerformanceMetricRequest(object_type="HostSystem", metric="cpu_usage_avg",
                                                                       window_minutes=60, minimum_samples=3)])
    original = module._PerformanceSampler.metric
    output = tmp_path / "perf.ndjson"
    probe = probe_module.install_perf_probe(output, scope={"run_id": "synthetic", "source": "offline synthetic"}, capture_rules=False)
    try:
        sampler = module._PerformanceSampler(content, plan)
        assert sampler.metric(entity, "cpu_usage_avg") == 40
        probe.record_inventory({"objects": [{"object_type": "HostSystem", "object_key": "host-1",
                                             "properties": {"cpu_usage_avg": 40, "password": "never-save"}}]})
    finally:
        probe.close()
    assert module._PerformanceSampler.metric is original
    assert manager.counter_reads == 1
    assert len(manager.calls) == 2
    assert manager.calls[0][0].startTime == manager.calls[1][0].startTime
    text = output.read_text("utf-8")
    assert "synthetic-secret-that-must-not-be-recorded" not in text
    assert "never-save" not in text
    events = [json.loads(line) for line in text.splitlines()]
    starts = [item for item in events if item["event"] == "query_start"]
    assert starts[0]["specs"][0]["start_time"] == manager.calls[0][0].startTime.isoformat()
    assert starts[0]["specs"][0]["metric_ids"] == [{"counter_id": 1, "instance": ""}]
    assert starts[1]["specs"][0]["metric_ids"] == [{"counter_id": 1, "instance": "*"}]
    results = [item for item in events if item["event"] == "query_result"]
    assert results[0]["error_type"] == "NoPermission"
    assert results[1]["response"][0]["series"][0]["values"] == [3000, 4000, 5000]
    assert results[1]["response"][0]["entity"]["server_guid"] == "vc-A"


def test_probe_rejects_replacing_evidence_and_marks_evidence_limit(tmp_path):
    output = tmp_path / "perf.ndjson"
    probe = probe_module.install_perf_probe(output, scope={"source": "offline synthetic"}, capture_rules=False, max_bytes=4096)
    try:
        probe.emit({"event": "synthetic_large_projection", "values": list(range(2000))})
    finally:
        probe.close()
    events = [json.loads(line) for line in output.read_text("utf-8").splitlines()]
    assert any(item["event"] == "evidence_limit" for item in events)
    assert verify.verify_events(events)["status"] == "unverified"
    with pytest.raises(FileExistsError):
        probe_module.install_perf_probe(output, scope={"source": "offline synthetic"}, capture_rules=False)


def test_probe_binds_actual_runtime_run_context_and_keeps_scope_isolated(tmp_path):
    from vstacklens.collection import pyvmomi_collector

    class Collector:
        def collect(self, context, plan):
            return {"objects": [], "collection_status": "collected"}

    fake_module = NS(_PerformanceSampler=pyvmomi_collector._PerformanceSampler, PyVmomiCollector=Collector)
    output = tmp_path / "scope.ndjson"
    probe = probe_module.install_perf_probe(output, scope={"target": "lab.example:443"}, module=fake_module, capture_rules=False)
    try:
        Collector().collect(NS(run_id="actual-run", customer_id="customer-A", site_id="site-A", vcenter_id="vc-A"), None)
    finally:
        probe.close()
    events = [json.loads(line) for line in output.read_text("utf-8").splitlines()]
    start = next(event for event in events if event["event"] == "probe_start")
    assert "run_id" not in start["scope"]
    inventory = next(event for event in events if event["event"] == "inventory")
    assert inventory["scope"]["run_id"] == "actual-run"
    assert inventory["scope"]["environment_id"] == "vc-A"
    assert inventory["scope"]["customer_scope"] == "customer-A"


def test_independent_verifier_has_no_production_import():
    import ast
    tree = ast.parse((TOOLS / "verify_perf.py").read_text("utf-8"))
    imports = [node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    assert not any(name and name.startswith("vstacklens") for name in imports)
