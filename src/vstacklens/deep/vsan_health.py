"""Retain per-test results from the Deep session's existing vSAN cache read."""
from __future__ import annotations

import hashlib
from datetime import datetime

from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
from vstacklens.deep.contracts import DatasetRecord, DeepSource, DeepWindow
from vstacklens.deep.host_preflight import field


def _applicable(cluster) -> bool | None:
    enabled = field(field(field(cluster, "configurationEx"), "vsanConfigInfo"), "enabled")
    if isinstance(enabled, bool):
        return enabled
    types = [str(field(field(item, "summary"), "type", "")).casefold() for item in field(cluster, "datastore", []) or []]
    if {"vsan", "vsandirect"}.intersection(types):
        return True
    return False if types and all(types) else None


def _checks(summary):
    checks = []
    for group in field(summary, "groups", []) or []:
        for test in field(group, "groupTests", []) or []:
            name = str(field(test, "testName", "") or "")
            identifier = str(field(test, "testId", "") or "")
            status = str(field(test, "testHealth", "") or "").casefold()
            if name or identifier:
                checks.append({"name": name, "test_id": identifier, "status": status or "unknown"})
    return checks


class CachedVsanHealthCollector(PyVmomiCollector):
    def __init__(self, *args, locale="server_default", **kwargs):
        super().__init__(*args, **kwargs)
        self.health_checks = {}
        self.locale = locale

    def _cluster_has_vsan_datastore(self, cluster):
        return _applicable(cluster) is True

    def _query_vsan_health_summary(self, health_system, cluster):
        key = str(field(cluster, "_moId") or field(cluster, "name") or "")
        data = {"checks": [], "locale": self.locale}
        self.health_checks[key] = data
        try:
            for method_name in ("VsanQueryVcClusterHealthSummary", "QueryClusterHealthSummary"):
                method = field(health_system, method_name)
                if not method:
                    continue
                try:
                    summary = method(cluster=cluster, fetchFromCache=True)
                except TypeError:
                    continue
                checks = _checks(summary)
                data.update(checks=checks, status="ok" if checks else "unavailable")
                stamp = field(summary, "timestamp")
                if isinstance(stamp, datetime) and stamp.tzinfo is not None:
                    data["cache_timestamp_utc"] = stamp.isoformat()
                if not checks:
                    data["reason"] = "no_health_tests_returned"
                return summary
            raise NotImplementedError("cached_vsan_health_unavailable")
        except Exception as exc:
            data.update(status="unavailable", reason=type(exc).__name__)
            raise


def request_health_locale(owner, content, clusters) -> str:
    if not any(_applicable(cluster) is True for cluster in clusters):
        return "not_applicable"
    set_locale = field(field(content, "sessionManager"), "SetLocale")
    if set_locale:
        try:
            set_locale("en")
            return "en_requested"
        except Exception as exc:
            owner._error_details(exc, "vSAN health session locale")
    return "server_default"


def health_records(owner, clusters, inventory, dataset_id, collected_at, stop):
    records = []
    captured = inventory.get("knowledge_health_checks") or {}
    for cluster in owner._track_objects("vsan.health.checks", clusters):
        if stop():
            break
        key = str(field(cluster, "_moId") or field(cluster, "name") or "")
        detail = captured.get(key)
        if detail is None:
            detail = {"checks": []}
            if _applicable(cluster) is False:
                detail["status"] = "not_applicable"
            else:
                detail.update(status="unavailable", reason="vsan_cached_health_not_collected")
        entity = owner._entity(cluster, "ClusterComputeResource")
        digest = hashlib.sha256(entity.stable_id.encode()).hexdigest()[:16]
        stamp = detail.get("cache_timestamp_utc") or collected_at
        records.append(DatasetRecord(
            record_id=f"vsan-health-checks-{digest}", dataset_id=dataset_id, kind="vsan_health", entity=entity,
            collected_at_utc=collected_at, source=DeepSource(api="VsanQueryVcClusterHealthSummary(fetchFromCache=True)"),
            selector={"metric": "health_checks"}, value=detail, raw_pointer=f"vsan/vsan_health.ndjson#vsan-health-checks-{digest}",
            window=DeepWindow(start=stamp, end=stamp, sample_count=len(detail["checks"]),
                              completeness=1 if detail["status"] == "ok" else 0),
        ))
    return records
