"""Read current diagnostic files fully, retaining typed signals and bounded excerpts."""
from __future__ import annotations

import hashlib
import time
from collections import defaultdict, deque
from datetime import UTC, datetime

from vstacklens.deep.contracts import DatasetRecord, DeepSource, DeepWindow
from vstacklens.deep.logs import classify_log_fault, log_category_for_descriptor, parse_log_line_timestamp


class LogStream:
    def __init__(self, shared_seen=None, *, knowledge=None, category=""):
        self.scanned = self.read_bytes = self.unknown_times = 0
        self.first = self.last = None
        self.rows = []
        self.first_proof = defaultdict(list)
        self.last_proof = defaultdict(lambda: deque(maxlen=5))
        self.generic_first, self.generic_last = [], deque(maxlen=5)
        self.generic_count = 0
        self.shared_seen = shared_seen if shared_seen is not None else set()
        self.duplicates = 0
        self.knowledge = knowledge
        self.category = category
        self.kb_rows = []

    def feed(self, text, number):
        from vstacklens.deep.log_signals import parse_signal_line
        text = str(text).rstrip("\r\n")
        self.scanned += 1
        self.read_bytes += len(text.encode("utf-8"))
        stamp = parse_log_line_timestamp(text)
        if stamp:
            self.first = min(self.first, stamp) if self.first else stamp
            self.last = max(self.last, stamp) if self.last else stamp
        else:
            self.unknown_times += 1
        if self.knowledge and self.knowledge.retain_log(self.category, text):
            self.kb_rows.append({
                "line": text, "source_line_number": number,
                "timestamp_utc": stamp.isoformat().replace("+00:00", "Z") if stamp else None,
                "content_hash": hashlib.sha256(text.encode()).hexdigest(),
            })
        parsed = parse_signal_line(text)
        if not parsed:
            self.generic_count += 1
            if stamp is None or any(word in text.casefold() for word in ("warning", "error", "failed", "panic")):
                proof = {"line": text[:4096], "source_line_number": number}
                if len(self.generic_first) < 5:
                    self.generic_first.append(proof)
                self.generic_last.append(proof)
            return
        identity = (stamp, hashlib.sha256(text.encode()).hexdigest())
        if stamp is not None and identity in self.shared_seen:
            self.duplicates += 1
            return
        if stamp is not None:
            self.shared_seen.add(identity)
        row = {"timestamp_utc": stamp.isoformat().replace("+00:00", "Z") if stamp else None,
               "source_line_number": number, "content_hash": hashlib.sha256(text.encode()).hexdigest(),
               "parsed_signal": parsed}
        index = len(self.rows)
        self.rows.append(row)
        group = str((parsed.get("asset"), parsed.get("driver"), parsed.get("nic"),
                     parsed.get("driver_error_type"), parsed.get("interfaces"), parsed.get("connection")))
        proof = (index, text[:4096])
        if len(self.first_proof[group]) < 5:
            self.first_proof[group].append(proof)
        self.last_proof[group].append(proof)

    def finish(self):
        for group in self.first_proof:
            for index, text in [*self.first_proof[group], *self.last_proof[group]]:
                self.rows[index]["line"] = text
        proofs = [{"line": row["line"], "source_line_number": row["source_line_number"]}
                  for row in self.rows if "line" in row]
        proofs.extend(self.generic_first)
        proofs.extend(self.generic_last)
        unique = {(row["source_line_number"], row["line"]): row for row in proofs}
        samples = sorted(unique.values(), key=lambda row: row["source_line_number"])
        return {"lines": [row["line"] for row in samples],
                "source_line_numbers": [row["source_line_number"] for row in samples],
                "analysis_rows": self.rows, "scanned_line_count": self.scanned,
                "source_bytes_read": self.read_bytes, "ordinary_line_count": self.generic_count,
                "time_unknown_line_count": self.unknown_times,
                "duplicate_signal_count": self.duplicates,
                "window_start": self.first.isoformat().replace("+00:00", "Z") if self.first else None,
                "window_end": self.last.isoformat().replace("+00:00", "Z") if self.last else None,
                "full_raw_file_retained": False, "selection_mode": "streamed_typed_signals",
                **({"kb_log_rows": self.kb_rows, "kb_pack_fingerprint": self.knowledge.fingerprint} if self.knowledge else {})}


def read_diagnostic_file(manager, host, key, *, stop=lambda: None, progress=None, shared_seen=None, knowledge=None, category=""):
    selection = LogStream(shared_seen, knowledge=knowledge, category=category)
    cursor, size, calls, last, last_tail = 0, 1000, 0, None, None
    complete, reason, error_type = False, None, None
    while True:
        reason = stop()
        if reason:
            break
        try:
            arguments = {"key": key, "start": cursor, "lines": size}
            if host is not None:
                arguments["host"] = host
            page = manager.BrowseDiagnosticLog(**arguments)
            calls += 1
        except Exception as exc:
            if size > 200 and any(token in type(exc).__name__.casefold()
                                  for token in ("invalidargument", "typeerror", "valueerror")):
                size = 200
                continue
            reason, error_type = classify_log_fault(exc), type(exc).__name__
            break
        lines = list(getattr(page, "lineText", []) or [])
        if not lines:
            complete = True
            break
        start, end = getattr(page, "lineStart", None), getattr(page, "lineEnd", None)
        if start is None or end is None or int(end) - int(start) + 1 != len(lines):
            reason = "line_range_unreliable"
            break
        start, end = int(start), int(end)
        if last is not None and end == last and cursor > last and str(lines[-1]) == last_tail:
            tail_arguments = {"key": key, "start": 2147483647, "lines": 1}
            if host is not None:
                tail_arguments["host"] = host
            try:
                tail = manager.BrowseDiagnosticLog(**tail_arguments)
                calls += 1
                complete = (getattr(tail, "lineEnd", None) == last
                            and list(getattr(tail, "lineText", []) or [])[-1:] == [last_tail])
            except Exception:
                complete = False
            if not complete:
                reason = "pagination_no_progress"
            break
        if last is not None and (start > last + 1 or end <= last):
            reason = "log_rotated_or_line_gap"
            break
        for offset, line in enumerate(lines):
            number = start + offset
            if last is None or number > last:
                selection.feed(line, number)
        last = end
        last_tail = str(lines[-1])
        cursor = end + 1
        if progress:
            progress({"read_lines": selection.scanned, "read_bytes": selection.read_bytes})
    return {**selection.finish(), "read_complete": complete, "pagination_complete": complete,
            "status": "ok" if complete and selection.scanned else "empty" if complete else "partial" if selection.scanned else reason,
            "reason": reason, "stop_reason": reason, "error_type": error_type,
            "page_count": calls, "page_size": size, "total_line_count": selection.scanned if complete else None,
            "byte_count_basis": "decoded_utf8_log_text", "truncated": not complete}


def log_record(entity, category, dataset_id, collected_at, payload, source, *, file_name=None):
    status = payload.get("status") or "error"
    scanned = int(payload.get("scanned_line_count") or 0)
    lines = list(payload.get("lines") or [])
    start, end = payload.get("window_start"), payload.get("window_end")
    metadata = {key: value for key, value in payload.items() if key != "lines"}
    metadata.update(log_status=status, log_category=category, requested_log_days=None,
                    retained_bytes=sum(len(line.encode()) for line in lines), time_source="line_timestamp" if start else "unknown",
                    source_status=payload.get("reason"), retained_line_count=len(payload.get("analysis_rows", [])))
    tag = "direct" if "DirectESXi" in source else "https" if "HTTPS" in source else "vcenter"
    return DatasetRecord(
        record_id=f"log-{entity.stable_id}-{category}-{tag}", dataset_id=dataset_id, kind="log", entity=entity,
        collected_at_utc=collected_at, source=DeepSource(api=source, collected_at_utc=collected_at),
        selector={"category": category, "source_status": status},
        window=DeepWindow(start=start or collected_at, end=end or collected_at, sample_count=scanned,
                          expected_sample_count=scanned, completeness=1 if payload.get("read_complete") else 0),
        value={"status": status, "reason": payload.get("reason"), "lines": lines, "source_file": file_name},
        unit="line", raw_pointer=f"logs/log.ndjson#{entity.stable_id}/{category}/{tag}", metadata=metadata,
        summary=f"已读取 {scanned} 行；保留规则所需的结构化信号与原文样本。",
    )


def read_complete_scope(owner, manager, host, entity, categories, dataset_id, collected_at, *,
                        resource_guard=None, direct_host_scope=False, shared_seen=None, stream_route=None, **kwargs):
    source = "vim.DiagnosticManager.DirectESXi.BrowseDiagnosticLog" if direct_host_scope else "vim.DiagnosticManager.BrowseDiagnosticLog"
    stop = lambda: "cancelled" if owner.cancel_requested() else resource_guard() if resource_guard else None
    attempts, descriptors = [], []
    blocked = stop()
    query_error = blocked
    if not blocked:
        try:
            descriptors = list(manager.QueryDescriptions(host=host) if host is not None else manager.QueryDescriptions())
        except Exception as exc:
            query_error = classify_log_fault(exc)
    mapping = {}
    for descriptor in descriptors:
        category = log_category_for_descriptor(descriptor, scope="host" if direct_host_scope or host is not None else "vcenter")
        mapping.setdefault(category, descriptor)
    attempts.append({"source": source.replace("BrowseDiagnosticLog", "QueryDescriptions"),
                     "scope": entity.stable_id, "status": "not_attempted" if blocked else query_error or "ok",
                     **({"reason": blocked} if blocked else {}),
                     "descriptors": [{"key": str(getattr(item, "key", "")),
                                      "file_name": str(getattr(item, "fileName", "")),
                                      "category": log_category_for_descriptor(item, scope="host" if direct_host_scope or host else "vcenter")}
                                     for item in descriptors[:512]], "reported_descriptor_count": len(descriptors)})
    records, interrupted = [], query_error if query_error in {"session_expired", "connection_lost", "timeout"} else None
    for category in categories:
        descriptor = mapping.get(category)
        reason = stop() or interrupted or query_error
        if reason or descriptor is None:
            payload = {"status": reason or "interface_unavailable", "reason": reason or "no matching diagnostic log descriptor",
                       "read_complete": False, "lines": []}
        else:
            notify = getattr(owner, "log_progress", None)
            route = stream_route or ("direct" if direct_host_scope else "vcenter")
            base = {"host_id": entity.stable_id, "host": entity.display_ref, "category": category,
                    "entity_type": entity.type, "source_route": route,
                    "completed_categories": len(records), "total_categories": 1 if entity.type == "vCenter" else 7}
            if notify:
                notify({**base, "kind": "file_start"})
            started = time.monotonic()
            def reading(counters):
                if notify:
                    notify({**base, "kind": "file_reading", **counters})
            payload = read_diagnostic_file(
                manager, host, descriptor.key, stop=stop, shared_seen=shared_seen, progress=reading,
                knowledge=getattr(owner, "_kb_pack", None), category="fdm" if category == "ha" else category,
            )
            if notify:
                notify({**base, "kind": "file_finished", "completed_categories": len(records) + 1,
                        "read_lines": payload.get("scanned_line_count", 0), "read_bytes": payload.get("source_bytes_read", 0),
                        "read_seconds": time.monotonic() - started})
            if payload.get("reason") in {"session_expired", "connection_lost", "timeout"}:
                interrupted = payload["reason"]
        record = log_record(entity, category, dataset_id, collected_at, payload, source,
                            file_name=getattr(descriptor, "fileName", None))
        records.append(record)
        attempts.append({"source": source, "scope": entity.stable_id, "category": category,
                         "status": payload.get("status"), "page_count": payload.get("page_count", 0),
                         "source_bytes_read": payload.get("source_bytes_read", 0), "read_complete": payload.get("read_complete", False)})
    return records, attempts, [record.selector["category"] for record in records if not record.metadata.get("read_complete")]
