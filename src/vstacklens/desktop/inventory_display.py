"""Numeric ordering preserves the original inventory text and stable row data."""
from __future__ import annotations

import math


def numeric_value(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def vm_sort_value(record, column):
    props = record["properties"]
    if column == 4:
        return numeric_value(props.get("vcpu_count"))
    if column == 5:
        return numeric_value(props.get("vm_memory_configured_mb", props.get("memory_mb")))
    if column == 6:
        return numeric_value(props.get("storage_committed_bytes"))
    if column == 7:
        snapshots = props.get("snapshots")
        return len(snapshots) if isinstance(snapshots, list) else None
    names = {
        0: record.get("object_name"), 1: props.get("host_name"), 2: props.get("power_state"),
        3: props.get("guest_os_actual") or props.get("guest_os_configured"),
    }
    value = names.get(column)
    return str(value).casefold() if value is not None else None


def vm_sort_key(record, column):
    value = vm_sort_value(record, column)
    default = 0 if column in (4, 5, 6, 7) else ""
    return value is None, default if value is None else value, record.get("object_name", "").casefold()
