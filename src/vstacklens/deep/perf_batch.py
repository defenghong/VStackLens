"""Batch read-only performance requests; isolate bad objects by splitting batches."""
from __future__ import annotations

import threading
import time
from collections import Counter
from types import SimpleNamespace

from vstacklens.deep.collection_concurrency import VCenterLimiter, bounded_map


def object_key(entity):
    return str(getattr(entity, "_moId", None) or getattr(entity, "name", None) or id(entity))


def metric_keys(spec):
    return [(object_key(spec.entity), int(metric.counterId), str(getattr(metric, "instance", "") or ""),
             int(getattr(spec, "intervalId", 0) or 0)) for metric in spec.metricId]


class PerformanceBatches:
    def __init__(self, manager, *, limiter=None, batch_size=75, concurrency=4, stop=lambda: None, progress=None):
        self.manager = manager
        self.limiter = limiter or VCenterLimiter(concurrency)
        self.batch_size, self.concurrency, self.stop = batch_size, concurrency, stop
        self.values, self.failed, self.no_data = {}, set(), set()
        self.errors = Counter()
        self.lock = threading.Lock()
        self.calls = 0
        self.elapsed = 0
        self.progress = progress
        self.total_objects = 0
        self.finished_calls = 0
        self.sampled_objects = set()

    def _progress(self, found):
        if self.progress:
            with self.lock:
                self.finished_calls += 1
                self.sampled_objects.update(key[0] for key in found)
                self.progress(len(self.sampled_objects), self.total_objects, self.finished_calls)

    def _query(self, specs):
        if not specs or self.stop():
            return
        with self.lock:
            self.calls += 1
        try:
            response = self.limiter.call(lambda: self.manager.QueryPerf(querySpec=specs) or [], stop=self.stop)
        except Exception as exc:
            self._progress(())
            if self.stop():
                return
            if len(specs) > 1:
                midpoint = len(specs) // 2
                self._query(specs[:midpoint])
                self._query(specs[midpoint:])
            else:
                with self.lock:
                    self.failed.update(metric_keys(specs[0]))
                    self.errors[type(exc).__name__] += 1
            return
        requested = {key for spec in specs for key in metric_keys(spec)}
        found = {}
        for result in response:
            entity = getattr(result, "entity", None)
            if entity is None and len(specs) == 1:
                entity = specs[0].entity
            if entity is None:
                continue
            identifier = object_key(entity)
            for series in getattr(result, "value", []) or []:
                if not getattr(result, "sampleInfo", None) or not getattr(series, "value", None):
                    continue
                metric = getattr(series, "id", None)
                candidates = [key for key in requested if key[0] == identifier]
                if metric is not None:
                    candidates = [key for key in candidates if key[1:3] == (
                        int(metric.counterId), str(getattr(metric, "instance", "") or ""))]
                if len(candidates) != 1:
                    continue
                key = candidates[0]
                found.setdefault(key, []).append(SimpleNamespace(
                    entity=entity, sampleInfo=list(getattr(result, "sampleInfo", []) or []), value=[series],
                ))
        with self.lock:
            self.values.update(found)
        self._progress(found)
        missing = [spec for spec in specs if not all(key in found for key in metric_keys(spec))]
        if not missing:
            return
        if len(specs) == 1:
            with self.lock:
                self.no_data.update(key for key in metric_keys(specs[0]) if key not in found)
        else:
            # Missing entity identifiers are never matched by response order.
            midpoint = max(1, len(missing) // 2)
            self._query(missing[:midpoint])
            self._query(missing[midpoint:])

    def preload(self, specs):
        start = time.monotonic()
        if not specs:
            return
        if self.progress:
            self.total_objects = len({object_key(spec.entity) for spec in specs})
        batches = [specs[index:index + self.batch_size] for index in range(0, len(specs), self.batch_size)]
        bounded_map(batches, self._query, limit=self.concurrency, stop=self.stop)
        self.elapsed = time.monotonic() - start

    def lookup(self, spec):
        return [result for key in metric_keys(spec) for result in self.values.get(key, [])]

    def summary(self):
        with self.lock:
            return {"batch_count": self.calls, "elapsed_seconds": round(self.elapsed, 3),
                    "failed_object_count": len({key[0] for key in self.failed}),
                    "no_sample_object_count": len({key[0] for key in self.no_data}),
                    "error_types": dict(self.errors), "requested_batch_size": self.batch_size,
                    "concurrency": self.limiter.summary()}

    def missing_count(self, entries):
        requested = {(object_key(entity), int(counter.key), instance, 300) for entity, counter, _name, instance in entries}
        return len({key[0] for key in requested & (self.failed | self.no_data)})


def collect_daily_performance(owner, content, datastores, dataset_id, collected_at, policy, resource_guard=None):
    from datetime import UTC, datetime, timedelta
    from pyVmomi import vim
    from vstacklens.deep.contracts import DatasetRecord, DeepSource, DeepWindow
    from vstacklens.deep.resource_monitor import LatchedResourceGuard
    started = time.monotonic()
    manager = getattr(content, "perfManager", None)
    owner._daily_performance_batch_meta = {"batch_count": 0, "failed_object_count": 0}
    if manager is None:
        return []
    guard = LatchedResourceGuard(resource_guard or (lambda: None))
    stop = lambda: "cancelled" if owner.cancel_requested() else guard()
    limiter = getattr(owner, "vcenter_limiter", None) or VCenterLimiter(policy.vcenter_concurrency)
    owner.vcenter_limiter = limiter
    counter_map = None
    ending = datetime.now(UTC)
    requests, selected = [], []
    for datastore in datastores:
        if stop():
            break
        if counter_map is None:
            counter_map = {int(counter.key): counter for counter in getattr(manager, "perfCounter", []) or []}
        try:
            available = limiter.call(lambda: manager.QueryAvailablePerfMetric(
                entity=datastore, beginTime=ending - timedelta(days=policy.history_days), endTime=ending,
            )) or []
        except Exception as exc:
            owner._error_details(exc, "PerformanceManager.QueryAvailablePerfMetric")
            continue
        if stop():
            break
        for metric in available:
            counter = counter_map.get(int(metric.counterId))
            name = str(getattr(getattr(counter, "nameInfo", None), "key", "") or "").casefold()
            if str(getattr(metric, "instance", "") or "") or not ("used" in name or "space" in name):
                continue
            spec = vim.PerformanceManager.QuerySpec(
                entity=datastore, metricId=[vim.PerformanceManager.MetricId(counterId=int(metric.counterId), instance="")],
                intervalId=86400, startTime=ending - timedelta(days=policy.history_days), endTime=ending, format="normal",
            )
            requests.append(spec)
            selected.append((owner._entity(datastore, "Datastore"), name, spec))
            break
    batch = PerformanceBatches(manager, limiter=limiter, batch_size=policy.perf_batch_size,
                               concurrency=policy.vcenter_concurrency, stop=stop,
                               progress=lambda done, total, calls: owner._advance(
                                   "performance.daily", completed=done, total=total, batch_count=calls,
                                   detail=f"已取得 {done} 个对象的样本，已处理 {calls} 个请求",
                               ))
    owner._advance("performance.daily", completed=0, total=len(requests), detail="正在读取历史样本")
    batch.preload(requests)
    owner._daily_performance_batch_meta = {**batch.summary(), "total_elapsed_seconds": round(time.monotonic() - started, 3)}
    records = []
    for entity, name, spec in selected:
        for result in batch.lookup(spec):
            values = list(getattr(result, "value", []) or [])
            samples = list(getattr(result, "sampleInfo", []) or [])
            for index, value in enumerate(values):
                if index >= len(samples) or getattr(samples[index], "timestamp", None) is None:
                    continue
                stamp = samples[index].timestamp.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
                records.append(DatasetRecord(
                    record_id=f"perf-{entity.stable_id}-{index}", dataset_id=dataset_id, kind="perf", entity=entity,
                    collected_at_utc=collected_at, source=DeepSource(api="PerformanceManager.QueryPerf", collector="pyvmomi.deep"),
                    selector={"counter": name}, window=DeepWindow(start=stamp, end=stamp, interval_sec=86400,
                                                                  sample_count=1, expected_sample_count=1),
                    interval_sec=86400, rollup="average", value=owner._json_value(value), unit="counter",
                    raw_pointer=f"perf/{entity.stable_id}.ndjson#{index}", metadata={"rule_id": "CAP-DEEP-001"},
                ))
    return records
