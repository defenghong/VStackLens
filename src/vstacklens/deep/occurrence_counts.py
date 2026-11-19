"""Keep the same seven-day count for grading and customer presentation."""
from datetime import UTC, timedelta


def window_counts(stamps, end, *, days=7):
    if end is None:
        return {}
    end = end.astimezone(UTC)
    stamps = sorted(stamp.astimezone(UTC) for stamp in stamps if stamp is not None and stamp.tzinfo is not None and stamp <= end)
    start = end - timedelta(days=days)
    recent = [stamp for stamp in stamps if stamp >= start]
    older = [stamp for stamp in stamps if stamp < start]
    return {
        "days": days, "start": start.isoformat(), "end": end.isoformat(),
        "count": len(recent), "older_count": len(older),
        "first": recent[0].isoformat() if recent else None, "last": recent[-1].isoformat() if recent else None,
        "older_first": older[0].isoformat() if older else None, "older_last": older[-1].isoformat() if older else None,
    }


def merge_window_counts(windows, *, total):
    if not windows or any(not window for window in windows):
        return {}
    keys = {(window.get("days"), window.get("start"), window.get("end")) for window in windows}
    if len(keys) != 1 or any(type(window.get(key)) is not int for window in windows for key in ("count", "older_count")):
        return {}
    count = sum(window["count"] for window in windows)
    older = sum(window["older_count"] for window in windows)
    if count + older != total:
        return {}
    result = {key: windows[0][key] for key in ("days", "start", "end")}
    result.update(count=count, older_count=older)
    for first, last in (("first", "last"), ("older_first", "older_last")):
        starts = [window[first] for window in windows if window.get(first)]
        ends = [window[last] for window in windows if window.get(last)]
        result[first], result[last] = min(starts, default=None), max(ends, default=None)
    return result
