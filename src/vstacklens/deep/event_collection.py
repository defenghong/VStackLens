from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from vstacklens.deep.event_rules import event_type_filters
from vstacklens.deep.history_paging import read_history_pages
from vstacklens.deep.history_records import HistoryReference, argument_reference, compact_event, event_class
from vstacklens.deep.pyvmomi_types import register_reference_types


def event_time(event: Any) -> datetime | None:
    value = (
        event.get("timestamp") or event.get("createdTime")
        if isinstance(event, dict)
        else getattr(event, "createdTime", None) or getattr(event, "time", None)
    )
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def event_key(event: Any) -> Any:
    return event.get("event_key", event.get("key")) if isinstance(event, dict) else getattr(event, "key", None)


def _event_identity(event: Any) -> tuple:
    key = event_key(event)
    if key is not None:
        return ("key", key)
    return ("sample", event_time(event), event_class(event), getattr(event, "fullFormattedMessage", ""))


def newest_events(events: list[Any]) -> list[Any]:
    floor = datetime.min.replace(tzinfo=UTC)
    def order(item: Any):
        try:
            key = int(event_key(item) or 0)
        except (ValueError, TypeError):
            key = 0
        return event_time(item) or floor, key
    return sorted(events, key=order, reverse=True)


def entity_lookup(typed_objects: tuple, resolve: Callable) -> dict[str, Any]:
    result = {}
    for objects, entity_type in typed_objects:
        for obj in objects:
            source_id = str(getattr(obj, "_moId", "") or "").casefold()
            if source_id:
                result[source_id] = resolve(obj, entity_type)
    return result


def collect_filtered_events(
    manager: Any,
    policy: Any,
    cancelled: Callable[[], bool],
    should_stop: Callable[[], str | None] | None,
    describe_error: Callable[[Exception, str], dict[str, Any]],
    progress: Callable[[dict[str, Any]], None] | None = None,
    event_type_ids=(),
) -> tuple[list[Any], dict[str, Any]]:
    from pyVmomi import vim

    end = datetime.now(UTC)
    begin = end - timedelta(days=policy.event_history_days)
    types = sorted(set(event_type_filters(manager)) | set(event_type_ids))
    meta = {
        "window_start": begin.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "window_end": end.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "event_type_filter": types, "read_order": "newest_first",
        "collector_cap": policy.max_history_records, "batches": 0, "degraded": False,
    }
    events: list[Any] = []

    if manager is None:
        meta.update(degraded=True, reason="event_manager_unavailable")
        return events, meta
    stop = "cancelled_before_event_query" if cancelled() else should_stop() if should_stop else None
    if stop:
        meta.update(degraded=True, reason=stop)
        return events, meta

    def create(start: datetime, finish: datetime):
        spec = vim.event.EventFilterSpec(
            time=vim.event.EventFilterSpec.ByTime(beginTime=start, endTime=finish),
            eventTypeId=types, disableFullMessage=False,
        )
        return manager.CreateCollectorForEvents(spec)

    def should_end():
        return "cancelled_during_event_query" if cancelled() else should_stop() if should_stop else None

    try:
        register_reference_types()
        read_history_pages(
            create, kind="Events", begin=begin, end=end, limit=policy.max_history_records,
            stop=should_end, meta=meta, retained=events,
            project=compact_event, identity=_event_identity, cursor_time=event_time, order_page=newest_events,
            progress=progress,
        )
    except Exception as exc:
        details = describe_error(exc, "EventManager")
        meta.update(degraded=True, reason=details["error_type"])
    events = newest_events(events)
    timestamps = [event_time(item) for item in events]
    timestamps = [item for item in timestamps if item is not None]
    meta["time_unknown_event_count"] = len(events) - len(timestamps)
    meta["actual_start"] = min(timestamps).isoformat().replace("+00:00", "Z") if timestamps else None
    meta["actual_end"] = max(timestamps).isoformat().replace("+00:00", "Z") if timestamps else None
    return events, meta


def raw_event_records(
    events: list[Any], cap: int, entity_lookup: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    lookup = entity_lookup or {}
    result = []
    for event in newest_events(events)[:max(0, cap)]:
        objects = []
        for field, nested, entity_type in (
            ("host", "host", "HostSystem"), ("vm", "vm", "VirtualMachine"),
            ("ds", "datastore", "Datastore"), ("net", "network", "Network"),
            ("computeResource", "computeResource", "ComputeResource"),
            ("entity", "entity", "ManagedEntity"),
        ):
            argument = getattr(event, field, None)
            if argument is None:
                continue
            reference = argument_reference(argument, nested)
            source_id = str(getattr(reference, "_moId", None) or getattr(reference, "value", "") or "")
            if not source_id:
                continue
            entity = lookup.get(source_id.casefold())
            ref_type = reference.type_name if isinstance(reference, HistoryReference) else None
            item = {
                "type": entity.type if entity else ref_type or entity_type,
                "id": entity.stable_id if entity else f"moid:{source_id}",
                "name": entity.display_ref if entity else str(getattr(argument, "name", "") or ""),
            }
            if item not in objects:
                objects.append(item)
        timestamp = event_time(event)
        host = getattr(event, "host", None)
        result.append({
            "timestamp": timestamp.isoformat().replace("+00:00", "Z") if timestamp else None,
            "event_type": str(
                getattr(event, "eventTypeId", None) or getattr(event, "eventId", None) or event_class(event)
            ),
            "event_key": event_key(event),
            "objects": objects,
            "host": str(getattr(host, "name", None) or ""),
            "message": str(getattr(event, "fullFormattedMessage", None) or getattr(event, "message", "") or "")[:500],
        })
    return result


def raw_event_reference_matches(
    raw: dict[str, Any], sample: dict[str, Any], object_id: str,
) -> bool:
    ids = {str(item.get("id") or "").casefold() for item in raw.get("objects", [])}
    return (
        str(raw.get("event_key")) == str(sample.get("event_key"))
        and event_time(raw) == event_time(sample)
        and object_id.casefold() in ids
    )


def event_analysis_incomplete(dataset, history) -> bool:
    if history.get("degraded"):
        return True
    if not history.get("raw_event_truncated"):
        return False
    count = history.get("record_count")
    retained = len(dataset.raw_events) + len(dataset.event_analysis_inputs)
    return not history.get("analysis_input_count") or type(count) is not int or retained < count


def event_input_rows(raw_events, analysis_inputs=()):
    """Yield exact Dataset pointers for the raw and compact overflow inputs."""
    for filename, rows in (("raw_event", raw_events), ("analysis_input", analysis_inputs)):
        for index, item in enumerate(rows, start=1):
            yield f"events/{filename}.ndjson#L{index}", item


def correlation_samples(
    events: list[Any], raw_events: list[dict[str, Any]],
    sample_builder: Callable, rule_ids: dict[int, set[str]], *, analysis_inputs=(),
) -> list[dict[str, Any]]:
    indexes = {
        str(item["event_key"]): (pointer, item)
        for pointer, item in event_input_rows(raw_events, analysis_inputs)
        if item.get("event_key") is not None
    }
    result = []
    for event in events:
        sample = sample_builder(event)
        sample["source_api"] = "EventManager.QueryEvents"
        sample["rule_ids"] = sorted(rule_ids.get(id(event), set()))
        match = indexes.get(str(sample.get("event_key")))
        if match is not None:
            pointer, raw = match
            sample["dataset_pointer"] = pointer
            sample["object_ids"] = [item["id"] for item in raw["objects"]]
            sample["timestamp"] = raw["timestamp"]
        result.append(sample)
    return result
