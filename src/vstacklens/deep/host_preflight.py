"""Read-only host metadata and credential matching; never serializes credentials."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit


def field(value: Any, name: str, default=None):
    try:
        return value.get(name, default) if isinstance(value, dict) else getattr(value, name, default)
    except Exception:
        return default


def host_name(host: Any) -> str:
    return str(field(host, "name") or field(host, "address") or "未知主机")


def host_key(host: Any) -> str:
    return str(field(host, "_moId") or field(host, "host_id") or field(host, "key") or field(host, "object_key") or host_name(host))


def filter_managed_hosts(hosts, requested):
    if requested is None:
        return hosts
    identifiers = {str(value).strip().casefold() for item in requested
                   for name in ("name", "address", "key", "host_id", "moref") if (value := item.get(name))}
    result = []
    for host in hosts:
        names = {host_name(host).casefold(), host_key(host).casefold()}
        if names & identifiers:
            result.append(host)
    return result


def management_ips(host: Any) -> list[str]:
    explicit = field(host, "management_ips", []) or []
    if isinstance(explicit, str):
        explicit = [explicit]
    single = field(host, "management_ip")
    if single:
        explicit = [*explicit, single]
    network = field(field(host, "config"), "network")
    manager = field(field(host, "configManager"), "virtualNicManager")
    selected = set()
    if manager is not None:
        try:
            selected = set(manager.QueryNetConfig("management").selectedVnic or [])
        except Exception:
            pass
    for nic in field(network, "vnic", []) or []:
        if field(nic, "key") in selected or field(nic, "device") in selected:
            address = field(field(field(nic, "spec"), "ip"), "ipAddress")
            if address:
                explicit.append(str(address))
    return list(dict.fromkeys(str(value).strip() for value in explicit if value))


def match_credentials(hosts: list[Any], credentials: list[Any]):
    matched = {}
    for host in hosts:
        names = {host_name(host).casefold(), str(field(host, "address", "")).casefold()}
        network = field(field(host, "config"), "network")
        for nic in field(network, "vnic", []) or []:
            address = field(field(field(nic, "spec"), "ip"), "ipAddress")
            if address:
                names.add(str(address).casefold())
        names.update(value.casefold() for value in field(host, "management_ips", []) or [])
        rows = [row for row in credentials if row.username.strip() and row.password
                and (row.host.strip().casefold() in names or row.host_alias.strip().casefold() in names)]
        distinct = {(row.host, row.username, row.password, row.port) for row in rows}
        if len(distinct) == 1:
            matched[host_key(host)] = rows[0]
    return matched


def _remote_servers(value: Any) -> list[str]:
    result = []
    for address in str(value or "").split(","):
        try:
            parsed = urlsplit(address.strip())
            if not parsed.scheme or not parsed.hostname:
                continue
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            result.append(f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else ""))
        except ValueError:
            continue
    return result


def read_log_settings(host: Any) -> dict:
    result = {"lockdown_mode": field(field(host, "config"), "lockdownMode"),
              "logger_rotation": {}, "remote_log_servers": []}
    manager = field(field(host, "configManager"), "advancedOption")
    if manager is None:
        result["settings_status"] = "unavailable"
        return result
    try:
        # A trailing dot selects the subtree. Only the explicit fields below
        # are retained; no unrelated advanced option values enter the result.
        rows = manager.QueryOptions(name="Syslog.") or []
        allowed = re.compile(r"^Syslog\.(?:global\.(?:logHost|defaultSize|defaultRotate)|loggers\."
                             r"(?:vmkernel|hostd|fdm|vpxa|vobd|syslog|vmkwarning)\.(?:size|rotate))$")
        values = {row.key: row.value for row in rows if allowed.fullmatch(str(row.key))}
        result["remote_log_servers"] = _remote_servers(values.get("Syslog.global.logHost"))
        for category in ("vmkernel", "fdm", "hostd", "vpxa", "vobd", "syslog", "vmkwarning"):
            size = values.get(f"Syslog.loggers.{category}.size", values.get("Syslog.global.defaultSize"))
            rotate = values.get(f"Syslog.loggers.{category}.rotate", values.get("Syslog.global.defaultRotate"))
            result["logger_rotation"][category] = {
                "size_kib": int(size) if isinstance(size, (int, float)) else None,
                "rotate_count": int(rotate) if isinstance(rotate, (int, float)) else None,
                "source": "logger" if f"Syslog.loggers.{category}.size" in values else "global_defaults",
            }
        result["settings_status"] = "ok"
    except Exception as exc:
        result.update(settings_status="unavailable", settings_error_type=type(exc).__name__)
    return result
