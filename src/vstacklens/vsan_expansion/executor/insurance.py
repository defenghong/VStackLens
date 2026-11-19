"""Address AND instance identity insurance; no bypass or automatic enrollment."""
from __future__ import annotations

import re


def normalize_address(value: str) -> str:
    match = re.fullmatch(r"(?:(?i:https)://)?(\[[0-9a-fA-F:]+\]|[^/:@?#\s]+)(?::([0-9]+))?/?", value.strip())
    if not match:
        raise ValueError("vCenter 地址必须为 HTTPS 主机地址，不含账号密码、路径或参数")
    port = int(match.group(2) or 443)
    if not 1 <= port <= 65535:
        raise ValueError("vCenter 端口不合法")
    host = match.group(1).rstrip(".").casefold()
    return host if port == 443 else f"{host}:{port}"


def allowed(snapshot, entries: list[dict] | None) -> bool:
    address = snapshot.origin.get("vcenter") or snapshot.get("vc.about", {}).get("address")
    instance = snapshot.get("vc.about", {}).get("instance_uuid")
    if not address or not instance:
        return False
    try:
        address = normalize_address(address)
        return any(normalize_address(str(row.get("address", ""))) == address and str(row.get("instance_uuid", "")).strip().lower() == str(instance).strip().lower()
                   for row in entries or [] if row.get("address") and row.get("instance_uuid"))
    except (ValueError, TypeError):
        return False


def require_allowed(snapshot, entries: list[dict] | None) -> None:
    if not allowed(snapshot, entries):
        raise PermissionError("该 vCenter 不在允许真实执行的清单里，或地址／instanceUuid 不匹配（在设置里添加并核实）")
