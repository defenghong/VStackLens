"""Route each managed host through its preflight-selected read-only source."""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import time
from vstacklens.deep.collection_concurrency import VCenterLimiter, LimitedManager, bounded_map
from typing import Any

from vstacklens.deep.esxi_sessions import EsxiSessionPool
from vstacklens.deep.host_preflight import host_key, host_name, read_log_settings
from vstacklens.deep.logs import normalize_powercli_logs, correlate_log_records
from vstacklens.deep.https_logs import read_https_log
from vstacklens.deep.log_stream import log_record
from vstacklens.deep.collection_progress import CollectionProgress, ProgressSteps, estimate_collection, probe_line_counts


CORE_CATEGORIES = ("vmkernel", "ha", "hostd", "vpxa")
EXTRA_CATEGORIES = ("vobd", "syslog", "vmkwarning")
ROUTE_LABELS = {"direct": "直连", "vcenter": "经 vCenter", "midstream_fallback": "中途回退"}
LOST_SESSION = {"connection_lost", "session_expired", "connection_failed", "timeout"}


def _tag(records, route, reason, settings):
    for record in records:
        record.metadata.update(
            source_route=route, source_route_label=ROUTE_LABELS[route], fallback_reason=reason,
            logger_rotation=settings.get("logger_rotation", {}),
            remote_log_servers=settings.get("remote_log_servers", []),
        )


def collect_host_logs(owner: Any, content, hosts, dataset_id, collected_at, policy, events, *, resource_guard=None):
    records, attempts = [], []
    progress = getattr(owner, "_progress", None) or ProgressSteps(getattr(owner, "progress_callback", None))
    stop = lambda: "cancelled" if owner.cancel_requested() else resource_guard() if resource_guard else None
    factory = getattr(owner, "session_pool_factory", EsxiSessionPool)
    limiter = getattr(owner, "vcenter_limiter", None) or VCenterLimiter(policy.vcenter_concurrency)
    owner.vcenter_limiter = limiter
    pool = None
    manager = getattr(content, "diagnosticManager", None)
    if manager is not None:
        manager = LimitedManager(manager, limiter, stop)

    def read_scope(manager, host, entity, categories, direct=False, shared_seen=None, route_override=None):
        if manager is None:
            result = normalize_powercli_logs(
                dataset_id=dataset_id, entity=entity, collected_at=collected_at,
                payloads=[{"key": category, "status": "interface_unavailable", "source": "DiagnosticManager",
                           "reason": "diagnostic_manager_unavailable", "lines": []} for category in categories],
            )
            return result, [], list(categories)
        return owner._read_diagnostic_log_scope(
            manager, host, entity, tuple(categories), dataset_id, collected_at,
            resource_guard=resource_guard, direct_host_scope=direct, stream_complete=True,
            budget_seconds=policy.budget_seconds, shared_seen=shared_seen,
            stream_route=route_override,
        )

    try:
        def preflight_progress(event):
            fields = {key: event[key] for key in ("completed", "total", "host_id", "host", "status", "success") if key in event}
            progress.update("preflight", **fields, force=True, detail=f"已处理 {event['completed']} 台主机的预检")

        with progress.stage("preflight", total=len(hosts)):
            pool = factory(hosts, owner.host_log_credentials, cancelled=owner.cancel_requested, vcenter_limiter=limiter, stop_reason=stop)
            preflight = pool.precheck(max_workers=policy.direct_concurrency, progress=preflight_progress)
            for host, check in zip(hosts, preflight):
                if not check["success"] and not stop():
                    check["line_counts"] = probe_line_counts(manager, host=host, cancelled=lambda: bool(stop()))
            progress.update("preflight", completed=len(preflight), outcome="partial" if stop() else None, emit=False)

        estimate = estimate_collection(preflight, vm_count=getattr(owner, "inventory_vm_count", 0),
                                       direct_limit=policy.direct_concurrency, vcenter_limit=policy.vcenter_concurrency)
        host_indexes = {host_key(host): index for index, host in enumerate(hosts, start=1)}

        def forward_log_progress(event):
            fields = {key: value for key, value in event.items() if key != "phase"}
            total, done = event["total_hosts"], event["completed_hosts"]
            remaining = event["expected_remaining_seconds"]
            progress.update(
                "logs.history", completed=done, total=total, total_hosts=total, completed_hosts=done,
                kind=event["kind"] if event["kind"] == "estimate" else "logs_progress",
                expected_remaining_seconds=remaining, estimate=event["estimate"], detail=f"已处理 {done}/{total} 台主机",
                force=event["kind"] == "estimate",
            )
            key = event.get("host_id")
            if key:
                phase = "logs.vcenter" if event.get("entity_type") == "vCenter" else "logs.host"
                progress.update(
                    phase, key=key, **fields, completed=event.get("completed_categories", 0),
                    total=event.get("total_categories"), detail=f"已读 {event['host_read_bytes'] / 2**20:.2f} MiB",
                    force=event["kind"] == "host_finished",
                )

        tracker = CollectionProgress(len(hosts), estimate, forward_log_progress if progress.callback else None)
        owner.log_progress = tracker.update
        tracker.update({"kind": "estimate", "phase": "logs"})
        environment = owner._environment_entity()
        with progress.stage("logs.vcenter", key=environment.stable_id, total=1, entity_type="vCenter"):
            global_records, global_attempts, _ = read_scope(manager, None, environment, ("vpxd",))
            progress.update("logs.vcenter", key=environment.stable_id, completed=len(global_records), total=1, emit=False)
        _tag(global_records, "vcenter", "", {})
        records.extend(global_records)
        attempts.extend(global_attempts)

        def collect_one(host):
            reason = stop()
            key, entity = host_key(host), owner._entity(host, "HostSystem", allow_remote=not reason)
            check = pool.results[key]
            route = "direct" if check["success"] else "vcenter"
            fields = {"host_id": entity.stable_id, "host": entity.display_ref, "host_key": key,
                      "source_route": route, "host_index": host_indexes[key], "total_hosts": len(hosts)}
            with progress.stage("logs.host", key=entity.stable_id, total=7, **fields):
                found, calls = read_host(host, entity, check, reason)
                if reason or stop():
                    progress.update("logs.host", key=entity.stable_id, outcome="skipped" if reason else "partial", emit=False)
                return found, calls

        def read_host(host, entity, check, reason):
            records, attempts = [], []
            seen_signals = set()
            key = host_key(host)
            settings = check if check.get("logger_rotation") or reason else read_log_settings(host)
            if reason:
                interrupted = normalize_powercli_logs(
                    dataset_id=dataset_id, entity=entity, collected_at=collected_at,
                    payloads=[{"key": category, "status": reason, "reason": reason, "source": "resource_guard"}
                              for category in CORE_CATEGORIES + EXTRA_CATEGORIES],
                )
                _tag(interrupted, "direct" if check["success"] else "vcenter", check["label"], settings)
                records.extend(interrupted)
                tracker.update({"kind": "host_finished", "host_id": entity.stable_id, "host": entity.display_ref,
                                "source_route": "direct" if check["success"] else "vcenter", "host_complete": False})
                return records, attempts
            if check["success"]:
                session = pool.sessions[key]
                direct_manager = getattr(session.content, "diagnosticManager", None)
                found, calls, _ = read_scope(direct_manager, None, entity, CORE_CATEGORIES, True, seen_signals)
                _tag(found, "direct", "", settings)
                records.extend(found)
                attempts.extend(calls)
                incomplete = [record.selector["category"] for record in found
                              if record.metadata.get("log_status") in LOST_SESSION
                              or (record.value or {}).get("reason") in LOST_SESSION
                              or record.metadata.get("source_status") in LOST_SESSION]
                if incomplete:
                    fallback, calls, _ = read_scope(manager, host, entity, incomplete, shared_seen=seen_signals,
                                                   route_override="midstream_fallback")
                    _tag(fallback, "midstream_fallback", "直连会话中断，仅回退尚未读完的类别", settings)
                    records.extend(fallback)
                    attempts.extend(calls)
                for category in EXTRA_CATEGORIES:
                    file_progress = {"host_id": entity.stable_id, "host": entity.display_ref, "source_route": "direct",
                                     "category": category, "completed_categories": len({item.selector["category"] for item in records}), "total_categories": 7}
                    tracker.update({**file_progress, "kind": "file_start"})
                    started = time.monotonic()
                    payload = read_https_log(session.endpoint, session.credential.port, session.credential, category,
                                             stop=stop, shared_seen=seen_signals,
                                             knowledge=getattr(owner, "_kb_pack", None),
                                             progress=lambda counts: tracker.update({**file_progress, "kind": "file_reading", **counts}))
                    record = log_record(entity, category, dataset_id, collected_at, payload, "DirectESXi.HTTPS",
                                        file_name=payload["source_path"])
                    _tag([record], "direct", "", settings)
                    records.append(record)
                    tracker.update({
                        **file_progress, "kind": "file_finished", "completed_categories": file_progress["completed_categories"] + 1,
                        "read_lines": payload.get("scanned_line_count", 0), "read_bytes": payload.get("source_bytes_read", 0),
                        "read_seconds": time.monotonic() - started,
                    })
            else:
                found, calls, _ = read_scope(manager, host, entity, CORE_CATEGORIES, shared_seen=seen_signals)
                _tag(found, "vcenter", check["label"], settings)
                records.extend(found)
                attempts.extend(calls)
                gaps = normalize_powercli_logs(
                    dataset_id=dataset_id, entity=entity, collected_at=collected_at,
                    payloads=[{"key": category, "status": "credentials_required" if check["status"] == "no_credentials" else check["status"],
                               "reason": "需要 ESXi 账号直连读取" if check["status"] == "no_credentials" else check["label"],
                               "source": "DirectESXi.HTTPS", "lines": []} for category in EXTRA_CATEGORIES],
                )
                _tag(gaps, "vcenter", check["label"], settings)
                records.extend(gaps)
            tracker.update({"kind": "host_finished", "host_id": entity.stable_id, "host": entity.display_ref,
                            "source_route": "direct" if check["success"] else "vcenter", "host_complete": True,
                            "completed_categories": 7, "total_categories": 7})
            return records, attempts

        def collect_group(group, limit):
            return bounded_map(group, collect_one, limit=limit, stop=stop)
        direct_hosts = [host for host in hosts if pool.results[host_key(host)]["success"]]
        vc_hosts = [host for host in hosts if not pool.results[host_key(host)]["success"]]
        with ThreadPoolExecutor(max_workers=2) as coordinator:
            futures = [coordinator.submit(collect_group, direct_hosts, policy.direct_concurrency),
                       coordinator.submit(collect_group, vc_hosts, policy.vcenter_concurrency)]
            for future in futures:
                done, unstarted = future.result()
                failed_hosts = set()
                for host, value, error in done:
                    if error is None:
                        found, calls = value
                        records.extend(found)
                        attempts.extend(calls)
                    else:
                        unstarted.append(host)
                        failed_hosts.add(host_key(host))
                        attempts.append({"host": host_name(host), "status": "error", "error_type": type(error).__name__})
                for host in unstarted:
                    guard_reason = stop()
                    entity = owner._entity(host, "HostSystem", allow_remote=not guard_reason)
                    reason = guard_reason or "read_error"
                    key = host_key(host)
                    if guard_reason and key not in failed_hosts:
                        progress.skipped(
                            "logs.host", key=entity.stable_id, host_id=entity.stable_id, host=entity.display_ref,
                            host_key=key, host_index=host_indexes[key], total_hosts=len(hosts),
                        )
                    gaps = normalize_powercli_logs(
                        dataset_id=dataset_id, entity=entity, collected_at=collected_at,
                        payloads=[{"key": category, "status": reason, "reason": reason, "source": "resource_guard"}
                                  for category in CORE_CATEGORIES + EXTRA_CATEGORIES],
                    )
                    _tag(gaps, "direct" if pool.results[host_key(host)]["success"] else "vcenter", reason, {})
                    records.extend(gaps)
        tracker.update({"kind": "logs_finished"})
    finally:
        owner.log_progress = None
        if pool is not None:
            pool.close()
    aliases = {str(getattr(host, "_moId", "")): owner._entity(host, "HostSystem").stable_id for host in hosts} if not stop() else {}
    correlate_log_records(records, events, window_seconds=policy.correlation_window_seconds,
                          object_id_aliases=aliases, event_rule_ids=owner._event_rule_ids_by_identity)
    records.sort(key=lambda record: (record.entity.stable_id, str(record.selector.get("category")), record.source.api))
    states = Counter(record.metadata.get("log_status") for record in records)
    return records, {
        "action": "logs.history", "status": "ok" if all(state in {"ok", "empty"} for state in states) else "partial",
        "source": "managed_host_preflight_routing", "preflight": preflight, "attempts": attempts,
        "vcenter_concurrency": limiter.summary(), "direct_concurrency": policy.direct_concurrency,
        "estimate": tracker.estimate, "read_budget_fields_ignored": True,
        "category_count": len(records), "successful_count": states["ok"] + states["empty"],
        "partially_successful_count": states["partial"], "covered_category_count": states["ok"] + states["partial"] + states["empty"],
        "source_record_count": len(records), "requested_log_days": None,
        "source_log_bytes_read": sum(int(record.metadata.get("source_bytes_read") or 0) for record in records),
        "retained_log_bytes": sum(int(record.metadata.get("retained_bytes") or 0) for record in records),
    }
