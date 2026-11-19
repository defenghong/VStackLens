from __future__ import annotations

import re
from typing import Any


def version_number(value: Any) -> int | None:
    match = re.fullmatch(r"(?:vmx-)?(\d+)", str(value or ""))
    return int(match[1]) if match else None


def hardware_baseline(vm: Any, cache: dict, minimum: str | None = None) -> dict:
    host = getattr(getattr(vm, "runtime", None), "host", None)
    host_id = str(getattr(host, "_moId", "") or id(host))
    if host_id not in cache:
        recommended, error = None, None
        browser = getattr(getattr(host, "parent", None), "environmentBrowser", None)
        if browser is not None:
            try:
                option = browser.QueryConfigOption(host=host)
                recommended = getattr(option, "version", None)
            except Exception as exc:
                error = type(exc).__name__
        cache[host_id] = {"host_recommended_version": recommended, "baseline_error_type": error}
    basis = dict(cache[host_id])
    minimum_number = version_number(minimum)
    recommended_number = version_number(basis["host_recommended_version"])
    available = [number for number in (minimum_number, recommended_number) if number is not None]
    required = max(available) if available else None
    return {
        **basis, "minimum_version": minimum if minimum_number is not None else None,
        "required_version": f"vmx-{required}" if required is not None else None,
        "baseline_source": (
            "当前主机默认配置版本与环境最低版本中的较高值" if minimum_number is not None and recommended_number is not None
            else "环境规定最低版本" if minimum_number is not None
            else "当前主机默认配置版本" if required is not None else "未取得适用基线"
        ),
        "baseline_available": required is not None,
    }


def below_baseline(version: Any, baseline: dict) -> bool:
    actual, minimum = version_number(version), version_number(baseline.get("required_version"))
    return actual is not None and minimum is not None and actual < minimum
