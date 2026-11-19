"""Read history without replaying a server cursor after a SOAP decode failure."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Callable

from vstacklens.deep.pyvmomi_types import record_decode_name, recover_history_references


_PAGE_SIZE = 1000
_MIN_WINDOW = timedelta(seconds=1)
_RECOVERY_WINDOW_LIMIT = 512
_MAX_CONSECUTIVE_BAD_ITEMS = 32


class _DecodeFailure(Exception):
    def __init__(self, error_type: str, *, latest: bool = False, returned_item: bool = False, missing_name: str | None = None) -> None:
        super().__init__(error_type)
        self.error_type = error_type
        self.latest = latest
        self.returned_item = returned_item
        self.missing_name = missing_name


class _StopHistory(Exception):
    pass


def _method(collector: Any, *names: str) -> Callable | None:
    return next((method for name in names if callable(method := getattr(collector, name, None))), None)


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def read_history_pages(
    factory: Callable[[datetime, datetime], Any], *, kind: str, begin: datetime, end: datetime,
    limit: int, stop: Callable[[], str | None], meta: dict[str, Any], retained: list[Any],
    project: Callable, identity: Callable, order_page: Callable, cursor_time: Callable | None = None,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> None:
    """Use the reverse cursor normally. Isolate undecodable data in time filters."""
    seen: set[Any] = set()
    skipped_errors: Counter[str] = Counter()
    oldest = None
    meta.update(batches=0, window_queries=0, opened_windows=0, decode_page_failures=0, skipped_count=0, skipped_count_exact=True, skipped_error_types={})

    def guard() -> None:
        if reason := stop():
            raise _StopHistory(reason)

    def decoded(call: Callable, *, latest: bool = False) -> list[Any]:
        try:
            with recover_history_references(meta):
                return call() or []
        except (KeyError, TypeError) as exc:
            trace = exc.__traceback__
            while trace and not (
                trace.tb_frame.f_globals.get("__name__") == "pyVmomi.SoapAdapter"
                and trace.tb_frame.f_code.co_name in {"StartElementHandler", "EndElementHandler"}
            ):
                trace = trace.tb_next
            if isinstance(exc, TypeError) and trace is None:
                raise
            decoder = trace.tb_frame.f_locals.get("self") if trace else None
            result_type = getattr(decoder, "resultType", None)
            returned_item = (
                not getattr(decoder, "isFault", True) and isinstance(result_type, type) and issubclass(result_type, list)
            )
            meta["decode_page_failures"] += 1
            name = record_decode_name(meta, exc) if isinstance(exc, KeyError) else None
            raise _DecodeFailure(type(exc).__name__, latest=latest, returned_item=returned_item, missing_name=name) from exc

    def store(page: list[Any]) -> tuple[Any, ...]:
        nonlocal oldest
        projected = order_page([project(row) for row in page])
        keys = []
        for row in projected:
            key = identity(row)
            keys.append(key)
            if key not in seen and len(retained) < limit:
                seen.add(key)
                retained.append(row)
        if progress and projected:
            if cursor_time:
                times = [stamp for row in projected if (stamp := cursor_time(row)) is not None]
                if times:
                    oldest = min([*times, oldest] if oldest else times)
            progress({"completed": len(retained), "batches": meta["batches"], "oldest_utc": _iso(oldest) if oldest else None})
        return tuple(keys)

    def skipped_window(start: datetime, finish: datetime, exc: _DecodeFailure, *, count: int | None) -> None:
        meta.setdefault("unreadable_windows", []).append({
            "start": _iso(start), "end": _iso(finish), "error_type": exc.error_type, "skipped_count": count,
            **({"missing_name": exc.missing_name} if exc.missing_name else {}),
        })
        if count is None:
            meta["skipped_count_exact"] = False
        else:
            skipped_errors[exc.error_type] += count
            meta["skipped_count"] += count
            meta["skipped_error_types"] = dict(skipped_errors)
        meta.update(degraded=True, reason="history_decode_gap")

    def read_singletons(collector: Any, start: datetime, finish: datetime) -> None:
        read_next = _method(collector, f"ReadNext{kind}", "ReadNext", "readNext")
        if read_next is None:
            raise _DecodeFailure("history_next_reader_unavailable")
        # A new collector starts at the oldest item. With maxCount=1 a
        # client-side decode error accounts for one returned slot.
        bad_items: Counter[tuple[str, str | None]] = Counter()
        consecutive = 0
        last = ()
        try:
            while len(retained) < limit:
                guard()
                meta["batches"] += 1
                try:
                    page = decoded(lambda: read_next(1))
                except _DecodeFailure as exc:
                    if not exc.returned_item:
                        skipped_window(start, finish, exc, count=None)
                        break
                    bad_items[(exc.error_type, exc.missing_name)] += 1
                    consecutive += 1
                    if consecutive >= _MAX_CONSECUTIVE_BAD_ITEMS:
                        skipped_window(start, finish, exc, count=None)
                        break
                    continue
                if not page:
                    break
                keys = store(page)
                del page
                if keys == last:
                    skipped_window(start, finish, _DecodeFailure("event_pagination_no_progress"), count=None)
                    break
                last = keys
                consecutive = 0
        finally:
            for (error_type, name), count in bad_items.items():
                skipped_window(start, finish, _DecodeFailure(error_type, missing_name=name), count=count)

    def read_window(start: datetime, finish: datetime, *, singletons: bool = False) -> None:
        meta["window_queries"] += 1
        collector = factory(start, finish)
        meta["opened_windows"] += 1
        try:
            if singletons:
                read_singletons(collector, start, finish)
                return
            reader = _method(collector, f"ReadPrevious{kind}", "ReadPrevious", "ReadPrev", "readPrev")
            if reader is None:
                raise RuntimeError("history_previous_reader_unavailable")
            if setter := _method(collector, "SetCollectorPageSize", "SetLatestPageSize"):
                setter(min(_PAGE_SIZE, limit))
            last = store(decoded(lambda: getattr(collector, "latestPage", []), latest=True))
            if reset := _method(collector, "ResetCollector", "Reset"):
                reset()
            while len(retained) < limit:
                guard()
                count = min(_PAGE_SIZE, limit - len(retained))
                meta["batches"] += 1
                page = decoded(lambda: reader(count))
                if not page:
                    return
                keys = store(page[:count])
                del page
                if keys == last:
                    raise _StopHistory("event_pagination_no_progress")
                last = keys
        finally:
            if destroy := _method(collector, "DestroyCollector", "destroyCollector", "Remove"):
                try:
                    destroy()
                except Exception as exc:
                    meta["cleanup_error_type"] = type(exc).__name__

    def recover_slice(start: datetime, finish: datetime) -> None:
        if len(retained) >= limit:
            return
        guard()
        if meta["window_queries"] >= _RECOVERY_WINDOW_LIMIT:
            meta.update(skipped_count_exact=False, unqueried_window={"start": _iso(begin), "end": _iso(finish)})
            raise _StopHistory("history_recovery_query_limit")
        small = finish - start <= _MIN_WINDOW
        try:
            read_window(start, finish, singletons=small)
        except _DecodeFailure as exc:
            if small:
                skipped_window(start, finish, exc, count=None)
                return
            middle = start + (finish - start) / 2
            recover_slice(middle, finish)
            recover_slice(start, middle - timedelta(microseconds=1))

    if limit <= 0:
        return
    try:
        try:
            read_window(begin, end)
        except _DecodeFailure as exc:
            if exc.latest:
                meta["latest_page_decode_error"] = exc.error_type
                # Reset and ReadPrevious exclude the viewable latest page.
                # A failed latestPage leaves its whole span unverified.
                # Start a fresh filtered query from the original window end.
            meta["history_recovery"] = "time_slices"
            # Event pages are newest-first by creation time. Keep their
            # completed prefix. Task filters use start time, not cursor order.
            times = [cursor_time(row) for row in retained] if cursor_time else []
            frontier = min(times) if times and all(times) else end
            finish = min(end, frontier)
            while finish >= begin and len(retained) < limit:
                start = max(begin, finish - timedelta(days=1))
                recover_slice(start, finish)
                finish = start - timedelta(microseconds=1)
        if len(retained) >= limit:
            raise _StopHistory("event_count_limit")
        meta["pagination_complete"] = not meta.get("unreadable_windows")
    except _StopHistory as exc:
        meta.update(degraded=True, reason=str(exc))
