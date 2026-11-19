"""Display-only trend summaries. Forecast rules and saved findings are unchanged."""
from datetime import timedelta
import math

from vstacklens.application.home_view import date_value, number, _day_number


def forecast_date(points, forecast):
    days = (forecast or {}).get("days")
    dates = [date_value(point.get("timestamp")) for point in points if number(point.get("value")) is not None]
    dates = [value for value in dates if value is not None]
    if not dates or not isinstance(days, (int, float)) or days <= 0:
        return None
    return max(dates) + timedelta(days=days)


def integer_ticks(values, *, percent=False):
    valid = [number(value) for value in values]
    largest = max([value for value in valid if value is not None] + [1])
    if percent:
        step = 5 if largest <= 20 else 10 if largest <= 50 else 25 if largest <= 100 else 20
        upper = max(step, math.ceil(largest / step) * step)
    else:
        raw = max(1, largest / 4)
        magnitude = 10 ** math.floor(math.log10(raw))
        step = next(value * magnitude for value in (1, 2, 5, 10) if value * magnitude >= raw)
        upper = max(step, math.ceil(largest / step) * step)
    return list(range(0, int(upper) + 1, max(1, int(step))))


def trend_attention(model):
    """At most six useful observations, deduplicated by stable object kind/name."""
    forecasts = model.get("forecasts", [])
    selected = {}

    def capacity(kind, name, current, threshold):
        candidates = [
            item.get("forecast")
            for item in forecasts
            if item.get("kind") == kind and item.get("target") == name
            and (kind == "memory" or item.get("threshold") == threshold)
        ]
        forecast = next((item for item in candidates if item is not None), None)
        if current is not None and current >= threshold:
            days = 0
            description = name + (" 集群内存使用率" if kind == "memory" else " 共享存储使用率")
            value = f"{current:g}%"
        else:
            days = (forecast or {}).get("days")
            if not isinstance(days, (int, float)) or days < 0 or days > 730:
                return
            metric = "集群内存" if kind == "memory" else "共享存储使用率"
            description = f"{name} {metric}按目前增速到 {threshold:g}%"
            value = f"约 {days:g} 天后"
        key = (kind, name)
        row = {"description": description, "value": value, "days": days, "kind": kind, "target": name}
        if key not in selected or selected[key]["days"] > days:
            selected[key] = row

    for cluster in model.get("clusters", []):
        capacity("memory", cluster["name"], number(cluster.get("memory", {}).get("percent")), 90)
    for store in model.get("stores", []):
        props = store.get("properties", {})
        count = number(props.get("datastore_host_count"))
        if count is None:
            count = number(props.get("attached_host_count"))
        if count is None and isinstance(props.get("datastore_host_names"), list):
            count = len(set(props["datastore_host_names"]))
        if count is None or count < 2:
            continue
        for threshold in (75, 90):
            capacity("storage", store["object_name"], number(props.get("used_percent")), threshold)
    snapshots = [
        point for point in model.get("trends", [])
        if date_value(point.get("timestamp")) is not None
    ]
    snapshots.sort(key=lambda point: date_value(point["timestamp"]))
    if len(snapshots) >= 2:
        first = number(snapshots[0].get("snapshot_vm_count"))
        last = number(snapshots[-1].get("snapshot_vm_count"))
        if first is not None and last is not None and first != last:
            selected[("snapshots", "all")] = {
                "description": "存在快照的虚拟机", "value": f"{first:g} → {last:g} 台",
                "days": 731, "kind": "snapshots", "target": "all",
            }
    expiry = []
    for kind, rows in (("证书", model.get("certificates", [])), ("授权", model.get("licenses", []))):
        for row in rows:
            days = 0 if row.get("days") == 0 else _day_number(row)
            if days is not None and days <= 365:
                expiry.append((days, kind, row))
    if expiry:
        days, kind, record = min(expiry, key=lambda item: item[0])
        selected[("expiry", "nearest")] = {
            "description": f"{record.get('name') or kind} {kind}到期",
            "value": f"{days} 天后" if days >= 0 else f"已到期 {-days} 天",
            "days": max(0, days), "kind": "expiry", "target": "nearest",
        }
    return sorted(selected.values(), key=lambda row: (row["days"], row["description"]))[:6]
