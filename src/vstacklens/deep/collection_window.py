from datetime import UTC, datetime, timedelta


def instant(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp if stamp.tzinfo else None
    except (ValueError, TypeError):
        return None


def collection_window(dataset):
    impact = dataset.manifest.impact
    start = instant(impact.get("collection_start_utc")) or instant(dataset.manifest.created_at_utc)
    end = instant(impact.get("collection_end_utc"))
    if end is None and start is not None:
        duration = next((item.get("elapsed_sec") for item in reversed(dataset.collection_log)
                         if item.get("action") == "resource.usage"), None)
        if isinstance(duration, (int, float)) and duration >= 0:
            end = start + timedelta(seconds=duration)
    return start, end


def grading_window(dataset):
    """Anchor replay to the inspection, independent of today's date."""
    end = collection_window(dataset)[1] or instant(dataset.manifest.created_at_utc)
    return (end - timedelta(days=30), end) if end else None


def grading_exclusion(stamp, window):
    if stamp is None or stamp.tzinfo is None or window is None:
        return "unknown_time"
    if stamp < window[0]:
        return "older_record"
    if stamp > window[1]:
        return "after_inspection"
    return None


class HistoricalExclusions:
    """Count excluded observations while retaining a real example per group."""

    def __init__(self):
        self.groups = {}

    def add(self, source, reason, stamp, pointer=None, object_name=None):
        key = source, reason, object_name
        group = self.groups.setdefault(key, {
            "source": source, "reason": reason, "object": object_name, "count": 0,
            "first_seen": None, "last_seen": None, "example_pointer": pointer,
        })
        group["count"] += 1
        if stamp is not None and stamp.tzinfo is not None:
            text = stamp.astimezone(UTC).isoformat()
            group["first_seen"] = min(group["first_seen"] or text, text)
            group["last_seen"] = max(group["last_seen"] or text, text)

    def diagnostic(self, action, window):
        return {
            "action": action, "status": "ok", "grading_days": 30,
            "grading_start": window[0].isoformat() if window else None,
            "grading_end": window[1].isoformat() if window else None,
            "earlier_and_ungraded": list(self.groups.values()),
        }
