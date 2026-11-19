"""Interpret vCenter appliance GET responses without persisting native payloads."""
from __future__ import annotations

import math
import re
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlencode


BACKUP_SCHEDULES = "/api/appliance/recovery/backup/schedules"
BACKUP_JOBS = "/api/appliance/recovery/backup/job/details"
MONITORING = "/api/appliance/monitoring"
MONITORING_QUERY = "/api/appliance/monitoring/query"
SERVICES = "/api/vcenter/services"
SIGNING_CERTIFICATE = "/api/vcenter/certificate-management/vcenter/signing-certificate"
TRUSTED_ROOTS = "/api/vcenter/certificate-management/vcenter/trusted-root-chains"
PARTITION_METRICS = re.compile(r"storage\.(util|used|totalsize)\.filesystem\.(.+)")
KNOWN_MOUNTS = {"root": "/", "boot": "/boot"}
BYTE_FACTORS = {
    "bytes": 1, "byte": 1, "b": 1, "kb": 1024, "kib": 1024, "mb": 1024 ** 2,
    "mib": 1024 ** 2, "gb": 1024 ** 3, "gib": 1024 ** 3, "tb": 1024 ** 4,
}
GB = 1024 ** 3
PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----")
SERVICE_STATE = {"STOPPED": "已停止", "STOPPING": "正在停止", "STARTING": "正在启动"}
SERVICE_NAMES = {
    "vpxd": "vCenter Server", "vpxd-svcs": "vCenter Server 服务",
    "vsphere-ui": "vSphere 客户端", "sps": "存储策略服务",
    "applmgmt": "vCenter 设备管理", "vapi-endpoint": "vCenter API 服务",
}


def _time(value):
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return stamp.astimezone(UTC) if stamp.utcoffset() is not None else None


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def backup_check(read, now):
    schedules = read(BACKUP_SCHEDULES)
    state, last_job, last_success = None, None, None
    if isinstance(schedules, dict) and all(isinstance(item, dict) for item in schedules.values()):
        enabled = [item for item in schedules.values() if item.get("enable") is True]
        if not enabled and all(item.get("enable") is False for item in schedules.values()):
            state = "unconfigured"
        if enabled:
            jobs = read(BACKUP_JOBS)
            if isinstance(jobs, dict):
                finished = []
                complete = True
                for item in jobs.values():
                    if not isinstance(item, dict):
                        complete = False
                        continue
                    status = item.get("status")
                    if status in {"RUNNING", "BLOCKED", "PENDING", "CANCELED"}:
                        continue
                    stamp = _time(item.get("end_time"))
                    if stamp is not None and stamp <= now and status in {"SUCCEEDED", "FAILED"}:
                        finished.append((stamp, status))
                    else:
                        complete = False
                if finished:
                    last_job, last_status = max(finished)
                    last_success = max((stamp for stamp, status in finished if status == "SUCCEEDED"), default=None)
                    scheduled = any(isinstance(item.get("recurrence_info"), dict) and item["recurrence_info"].get("days")
                                    for item in enabled)
                    if complete and last_status == "FAILED":
                        state = "failed"
                    elif complete and last_success is not None:
                        if now - last_success > timedelta(days=7):
                            state = "overdue" if scheduled else None
                        else:
                            state = "ok"
    return {"vc_backup_state": state, "vc_backup_last_job": last_job.isoformat() if last_job else None,
            "vc_backup_last_success": last_success.isoformat() if last_success else None}


def service_check(read):
    services = read(SERVICES)
    issues = []
    complete = isinstance(services, dict) and bool(services)
    for key, item in services.items() if isinstance(services, dict) else ():
        if not isinstance(item, dict):
            complete = False
            continue
        startup = item.get("startup_type")
        state = item.get("state")
        if startup == "AUTOMATIC":
            if state in SERVICE_STATE:
                label = SERVICE_NAMES.get(key, str(key))
                issues.append({"service": label, "state": SERVICE_STATE[state]})
            elif state != "STARTED":
                complete = False
        elif startup not in {"MANUAL", "DISABLED"}:
            complete = False
    return {"vc_auto_service_issue_count": len(issues) if issues or complete else None,
            "vc_auto_service_issues": issues or None}


def _catalog(data):
    partitions = {}
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            metric = item.get("id")
            match = PARTITION_METRICS.fullmatch(metric) if isinstance(metric, str) else None
            if match:
                kind, key = match.groups()
                partitions.setdefault(key, {})[kind] = item
    return partitions


def _samples(response, now):
    samples = {}
    for series in response if isinstance(response, list) else ():
        if not isinstance(series, dict):
            continue
        stamp = _time(series.get("end_time"))
        if stamp is None or not now - timedelta(minutes=20) <= stamp <= now + timedelta(minutes=1):
            continue
        values = series.get("data")
        value = _number(values[-1]) if isinstance(values, list) and values else None
        if value is not None and isinstance(series.get("name"), str):
            samples[series["name"]] = (value, stamp)
    return samples


def _partition_detail(key, metrics, samples):
    observed = {kind: samples.get(item["id"]) for kind, item in metrics.items()}
    total, used, utilization = (observed.get(kind) for kind in ("totalsize", "used", "util"))
    remaining = None
    unit = str(metrics.get("util", {}).get("units") or "").casefold().rsplit(".", 1)[-1]
    percent = utilization[0] if utilization and unit == "percent" and utilization[0] <= 100 else None
    if total and used and total[1] == used[1]:
        total_unit = str(metrics["totalsize"].get("units") or "").casefold().rsplit(".", 1)[-1]
        used_unit = str(metrics["used"].get("units") or "").casefold().rsplit(".", 1)[-1]
        if total_unit in BYTE_FACTORS and used_unit in BYTE_FACTORS:
            capacity = total[0] * BYTE_FACTORS[total_unit]
            used_bytes = used[0] * BYTE_FACTORS[used_unit]
            if 0 <= used_bytes <= capacity and capacity > 0:
                remaining = (capacity - used_bytes) / GB
                if percent is None:
                    percent = 100 * used_bytes / capacity
    if remaining is None and total and utilization and total[1] == utilization[1] and percent is not None:
        units = str(metrics["totalsize"].get("units") or "").casefold().rsplit(".", 1)[-1]
        if units in BYTE_FACTORS and total[0] > 0:
            remaining = total[0] * BYTE_FACTORS[units] * (100 - percent) / (100 * GB)
    if percent is None:
        return None
    mount = next((item["instance"] for item in metrics.values()
                  if isinstance(item.get("instance"), str) and item["instance"].startswith("/")), None)
    return {"partition": mount or KNOWN_MOUNTS.get(key, key), "used_percent": percent, "remaining_gb": remaining}


def partition_check(read, now, version=None):
    catalog = _catalog(read(MONITORING))
    details = []
    if catalog:
        ids = sorted({item["id"] for metrics in catalog.values() for item in metrics.values()})
        params = {
            "interval": "MINUTES5", "function": "AVG", "names": ids,
            "start_time": (now - timedelta(minutes=15)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "end_time": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        data = _samples(read(f"{MONITORING_QUERY}?{urlencode(params, doseq=True, safe=':')}"), now)
        details = [row for key, metrics in sorted(catalog.items()) if (row := _partition_detail(key, metrics, data))]
    names = {row["partition"] for row in details}
    unreported = [key for key in ("root", "boot") if key not in catalog] if catalog and str(version or "").startswith("8.") else []
    missing = [label for key, label in KNOWN_MOUNTS.items() if label not in names and key not in unreported] if details else []
    return {
        "vc_partition_max_used_percent": max((row["used_percent"] for row in details), default=None),
        "vc_partition_details": details or None,
        "vc_partition_unreported": unreported,
        "vc_partition_missing": missing,
    }


def supports_certificate_checks(version):
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:\.|$)", str(version or "").strip())
    return bool(match and tuple(map(int, match.groups())) >= (8, 0, 3))


def _certificate_rows(chain, decode, *, only_leaf=False):
    certificates = chain.get("cert_chain") if isinstance(chain, dict) else None
    if not isinstance(certificates, list) or not certificates:
        return [], False
    rows = []
    selected = certificates[:1] if only_leaf else certificates
    total = 0
    for value in selected:
        entries = (PEM_BLOCK.findall(value) or [value]) if isinstance(value, str) else [None]
        if only_leaf:
            entries = entries[:1]
        total += len(entries)
        for pem in entries:
            detail = decode(pem) if pem is not None else None
            if isinstance(detail, dict) and type(detail.get("days_remaining")) is int:
                rows.append({key: detail.get(key) for key in ("subject", "issuer", "not_after", "days_remaining")})
    return rows, len(rows) == total


def _certificate_check(kind, rows, complete):
    minimum = min((row["days_remaining"] for row in rows), default=None)
    return {f"vc_{kind}_days_remaining": minimum, f"vc_{kind}_complete": complete,
            f"vc_{kind}_certificates": rows or None}


def signing_certificate_check(read, decode):
    payload = read(SIGNING_CERTIFICATE)
    chain = payload.get("active_cert_chain") if isinstance(payload, dict) else None
    rows, complete = _certificate_rows(chain, decode, only_leaf=True)
    return _certificate_check("sts", rows, complete)


def trusted_roots_check(read, decode):
    payload = read(TRUSTED_ROOTS)
    rows = []
    complete = isinstance(payload, list) and bool(payload)
    for entry in payload if isinstance(payload, list) else ():
        key = entry.get("chain") if isinstance(entry, dict) else entry
        if not isinstance(key, str) or not key.strip():
            complete = False
            continue
        response = read(f"{TRUSTED_ROOTS}/{quote(key, safe='')}")
        chain = response.get("cert_chain") if isinstance(response, dict) else None
        found, known = _certificate_rows(chain, decode)
        rows.extend(found)
        complete &= known
    return _certificate_check("trusted_root", rows, complete)
