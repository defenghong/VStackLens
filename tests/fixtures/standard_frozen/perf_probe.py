"""Ephemeral QueryPerf evidence. No network calls, credentials, or product writes.

Install after the timing wrappers and close before restoring those wrappers.
The perfManager proxy observes exactly the property/read calls the product makes;
it never retrieves extra counters, entity properties, samples, or history.
"""
from __future__ import annotations

from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
import itertools
import json
import math
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit


METRIC_NAMES = {
    "cluster_cpu_usage_avg", "cpu_usage_avg", "memory_usage_avg", "latency_avg_ms",
    "cpu_ready_percent", "swap_or_balloon_mb", "pnic_error_count", "pnic_error_detail",
}
SCOPE_KEYS = {"run_id", "environment_id", "target", "customer_scope", "environment_scope", "vcenter_instance_uuid", "source"}


def _iso(value):
    return value.isoformat() if isinstance(value, datetime) else None


def _identity(entity):
    # All fields below are local SDK reference metadata, never remote properties.
    stub = getattr(entity, "_stub", None)
    host = str(getattr(stub, "host", "") or "")
    parsed = urlsplit("//" + host)
    safe_host = parsed.hostname or ""
    if parsed.port:
        safe_host += ":" + str(parsed.port)
    return {"object_type": str(getattr(type(entity), "_wsdlName", type(entity).__name__)).removeprefix("vim."),
            "moid": str(getattr(entity, "_moId", "") or ""),
            "server_guid": str(getattr(entity, "_serverGuid", "") or "") or None,
            "endpoint_host": safe_host,
            "service_path": str(getattr(stub, "path", "") or "")}


def _counter(counter):
    group = getattr(getattr(counter, "groupInfo", None), "key", None)
    name = getattr(getattr(counter, "nameInfo", None), "key", None)
    rollup = getattr(counter, "rollupType", None)
    return {"counter_id": getattr(counter, "key", None), "name": f"{group}.{name}.{rollup}",
            "unit": getattr(getattr(counter, "unitInfo", None), "key", None),
            "stats_type": str(getattr(counter, "statsType", "") or ""),
            "rollup_type": str(rollup or "")}


def _spec(spec):
    return {"entity": _identity(spec.entity),
            "metric_ids": [{"counter_id": metric.counterId, "instance": metric.instance} for metric in spec.metricId or []],
            "start_time": _iso(getattr(spec, "startTime", None)),
            "end_time": _iso(getattr(spec, "endTime", None)),
            "interval_id": getattr(spec, "intervalId", None),
            "max_sample": getattr(spec, "maxSample", None), "format": getattr(spec, "format", None)}


def _response(response):
    return [{"entity": _identity(getattr(row, "entity", None)),
             "sample_info": [{"timestamp": _iso(getattr(sample, "timestamp", None)),
                               "interval": getattr(sample, "interval", None)} for sample in getattr(row, "sampleInfo", []) or []],
             "series": [{"counter_id": getattr(getattr(series, "id", None), "counterId", None),
                         "instance": getattr(getattr(series, "id", None), "instance", None),
                         "values": [_raw_number(value) for value in getattr(series, "value", []) or []]}
                        for series in getattr(row, "value", []) or []]}
            for row in response or []]


def _raw_number(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value if math.isfinite(value) else str(value)
    # PerfMetricIntSeries is int64, so arbitrary strings/objects are a type
    # failure, not evidence to stringify into a credential-free projection.
    return {"invalid_numeric_type": type(value).__name__}


class _PerfProxy:
    def __init__(self, manager, probe, sampler_id):
        self._manager, self._probe, self._sampler_id = manager, probe, sampler_id

    def __getattr__(self, name):
        return getattr(self._manager, name)

    @property
    def perfCounter(self):
        try:
            values = self._manager.perfCounter
        except Exception as exc:
            self._probe.emit({"event": "counter_catalog", "sampler_id": self._sampler_id,
                              "error_type": type(exc).__name__, "counters": []})
            raise
        self._probe.capture("counter_catalog", lambda: {
            "sampler_id": self._sampler_id, "error_type": None,
            "counters": [item for counter in values or []
                         if (item := _counter(counter))["name"] in self._probe.counter_names]})
        return values

    def QueryPerf(self, *args, **kwargs):
        probe = self._probe
        call_id = next(probe.ids)
        metric = probe.active_metric.get()
        if metric is not None:
            metric["query_ids"].append(call_id)
        at = datetime.now(timezone.utc).isoformat()
        specs = kwargs.get("querySpec", args[0] if args else [])
        # Capture the actual SDK-created query immediately before its invocation.
        probe.capture("query_start", lambda: {"query_id": call_id, "sampler_id": self._sampler_id,
                      "metric_id": metric["metric_id"] if metric else None,
                      "source_called_at_utc": at, "specs": [_spec(spec) for spec in specs]})
        tick = time.perf_counter()
        try:
            response = self._manager.QueryPerf(*args, **kwargs)
        except Exception as exc:
            probe.emit({"event": "query_result", "query_id": call_id, "error_type": type(exc).__name__,
                        "duration_seconds": time.perf_counter() - tick, "response": [],
                        "source_returned_at_utc": datetime.now(timezone.utc).isoformat()})
            raise
        elapsed = time.perf_counter() - tick
        returned_at = datetime.now(timezone.utc).isoformat()
        probe.capture("query_result", lambda: {"query_id": call_id, "error_type": None,
                      "duration_seconds": elapsed, "source_returned_at_utc": returned_at,
                      "response": _response(response)})
        return response


class _ContentProxy:
    def __init__(self, content, probe, sampler_id):
        self._content, self._probe, self._sampler_id = content, probe, sampler_id

    def __getattr__(self, name):
        value = getattr(self._content, name)
        if name == "perfManager" and value is not None:
            return _PerfProxy(value, self._probe, self._sampler_id)
        return value


class PerfEvidenceProbe:
    def __init__(self, output_path, scope, *, max_bytes=8 * 2**20, module=None, capture_rules=True):
        if set(scope) - SCOPE_KEYS:
            raise ValueError("Use only documented, credential-free scope keys")
        from vstacklens.collection import pyvmomi_collector
        self.module = module or pyvmomi_collector
        self.scope = dict(scope)
        self.path = Path(output_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.stream = self.path.open("x", encoding="utf-8")
        self.max_bytes, self.bytes_written = max_bytes, 0
        self.lock = threading.RLock()
        self.ids = itertools.count(1)
        self.active_metric = ContextVar("perf_evidence_metric", default=None)
        self.overhead_seconds = 0.0
        self.capture_errors = 0
        self.limited, self.closed = False, False
        self.restore = []
        self.counter_names = {name for names in self.module._PerformanceSampler.METRIC_COUNTERS.values() for name in names}
        self.emit({"event": "probe_start", "scope": self.scope,
                   "source": "new final-version run; not reconstruction of prior 69 values",
                   "max_bytes": max_bytes, "sampling_policy": "unaltered product QuerySpec and response"})
        self._install(capture_rules)

    def emit(self, row):
        tick = time.perf_counter()
        with self.lock:
            if self.closed or self.limited:
                return
            line = json.dumps({"recorded_at_utc": datetime.now(timezone.utc).isoformat(),
                               "scope": dict(self.scope), **row}, ensure_ascii=False, allow_nan=False) + "\n"
            size = len(line.encode("utf-8"))
            if self.bytes_written + size > self.max_bytes - 1024:
                self.limited = True
                line = json.dumps({"event": "evidence_limit", "max_bytes": self.max_bytes,
                                   "accuracy_status": "unverified; raw evidence incomplete"}) + "\n"
                size = len(line.encode("utf-8"))
            self.stream.write(line)
            self.bytes_written += size
            self.overhead_seconds += time.perf_counter() - tick

    def capture(self, event, build):
        tick = time.perf_counter()
        try:
            row = {"event": event, **build()}
        except Exception as exc:
            self.overhead_seconds += time.perf_counter() - tick
            self.capture_errors += 1
            self.emit({"event": "probe_capture_error", "stage": event, "error_type": type(exc).__name__})
        else:
            self.overhead_seconds += time.perf_counter() - tick
            self.emit(row)

    def _patch(self, cls, name, wrapper):
        original = getattr(cls, name)
        wrapped = wrapper(original)
        setattr(cls, name, wrapped)
        self.restore.append((cls, name, original, wrapped))

    def _install(self, capture_rules):
        sampler = self.module._PerformanceSampler
        probe = self

        def initializer(original):
            @wraps(original)
            def wrapped(instance, content, plan):
                identity = next(probe.ids)
                instance._perf_evidence_sampler_id = identity
                original(instance, _ContentProxy(content, probe, identity), plan)
            return wrapped
        self._patch(sampler, "__init__", initializer)

        def metric_wrapper(method):
            def factory(original):
                @wraps(original)
                def wrapped(instance, entity, canonical_metric):
                    row = {"metric_id": next(probe.ids), "sampler_id": instance._perf_evidence_sampler_id,
                           "method": method, "canonical_metric": canonical_metric, "entity": _identity(entity),
                           "query_ids": [], "window_minutes": 60, "minimum_samples": 3}
                    for request in instance.plan.performance_metrics:
                        if request.metric == canonical_metric:
                            row.update(window_minutes=request.window_minutes, minimum_samples=request.minimum_samples)
                            break
                    token = probe.active_metric.set(row)
                    try:
                        result = original(instance, entity, canonical_metric)
                    except Exception as exc:
                        probe.emit({"event": "metric", **row, "error_type": type(exc).__name__, "production_value": None})
                        raise
                    else:
                        probe.emit({"event": "metric", **row, "error_type": None, "production_value": result})
                        return result
                    finally:
                        probe.active_metric.reset(token)
                return wrapped
            return factory
        self._patch(sampler, "metric", metric_wrapper("metric"))
        self._patch(sampler, "metric_detail", metric_wrapper("metric_detail"))

        if hasattr(self.module, "PyVmomiCollector"):
            def collect_wrapper(original):
                @wraps(original)
                def wrapped(instance, *args, **kwargs):
                    context = kwargs.get("context", args[0] if args else None)
                    probe.bind_run(context)
                    result = original(instance, *args, **kwargs)
                    probe.record_inventory(result)
                    return result
                return wrapped
            self._patch(self.module.PyVmomiCollector, "collect", collect_wrapper)
        if capture_rules:
            from vstacklens.rules.executor import RuleExecutor
            def execute_wrapper(original):
                @wraps(original)
                def wrapped(instance, run, inventory, rules):
                    probe.bind_run(run)
                    result = original(instance, run, inventory, rules)
                    by_rule = {rule.rule_id: rule for rule in rules if rule.data_source.source_domain == "performance"}
                    targets = {(obj.object_type, obj.object_key): obj for obj in inventory.objects}
                    for item in result:
                        rule = by_rule.get(item["rule_id"])
                        if rule is None:
                            continue
                        target = targets[(item["object_type"], item["object_key"])]
                        probe.capture("rule_input", lambda: {
                            "run_id": item["run_id"], "rule_id": item["rule_id"], "object_type": item["object_type"], "object_key": item["object_key"],
                            "metric_values": {name: target.properties.get(name) for name in rule.data_source.api_paths if name in METRIC_NAMES},
                            "sampling": rule.data_source.sampling, "result_status": item["result_status"],
                            "observed_metric": str(rule.evidence_schema.get("current_value_path") or ""),
                            "observed_value": item["observed_value"], "risk_level": item["risk_level"],
                            "data_quality": item.get("evidence", {}).get("data_quality")})
                    return result
                return wrapped
            self._patch(RuleExecutor, "execute", execute_wrapper)

    def bind_run(self, context):
        if context is None or not getattr(context, "run_id", None):
            return
        run_scope = {"run_id": context.run_id, "customer_scope": context.customer_id,
                     "environment_scope": context.site_id, "environment_id": context.vcenter_id}
        if all(self.scope.get(key) == value for key, value in run_scope.items()):
            return
        self.scope.update(run_scope)
        self.emit({"event": "run_scope", "source": "actual RunContext, not a fabricated run ID"})

    def record_inventory(self, raw):
        self.capture("inventory", lambda: {
            "collection_status": raw.get("collection_status"),
            "objects": [{"object_type": obj["object_type"], "object_key": obj["object_key"],
                         "metric_values": {name: value for name, value in obj.get("properties", {}).items() if name in METRIC_NAMES}}
                        for obj in raw.get("objects", [])]})

    def close(self):
        if self.closed:
            return
        conflicts = []
        for cls, name, original, wrapped in reversed(self.restore):
            if getattr(cls, name) is wrapped:
                setattr(cls, name, original)
            else:
                conflicts.append(cls.__name__ + "." + name)
        self.emit({"event": "probe_end", "capture_errors": self.capture_errors,
                   "instrumentation_seconds": self.overhead_seconds,
                   "overhead_note": "nonoverlapping measured projection and serialization/write sections; wrapper bookkeeping not isolated; no network time included",
                   "restore_conflicts": conflicts, "bytes_written_before_end": self.bytes_written})
        self.closed = True
        self.stream.close()


def install_perf_probe(output_path, *, scope, max_bytes=8 * 2**20, module=None, capture_rules=True):
    return PerfEvidenceProbe(output_path, scope, max_bytes=max_bytes, module=module, capture_rules=capture_rules)
