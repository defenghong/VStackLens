"""Compare only the configured option and its versioned guide baseline."""
from __future__ import annotations

import operator
import re

from vstacklens.core.enums import RuleResultStatus as Status


def release_tuple(value):
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)*", str(value or "").strip())
    return tuple(int(part or 0) for part in match.groups()) if match else None


def _typed(value, expected):
    if isinstance(expected, bool):
        if isinstance(value, bool):
            return value
        return {"true": True, "1": True, "false": False, "0": False}.get(str(value).strip().casefold())
    if isinstance(expected, int):
        if isinstance(value, int) and not isinstance(value, bool):
            return int(value)
        if isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
            try:
                return int(value)
            except ValueError:
                return None
        return None
    return value.strip() if isinstance(value, str) else None


def evaluate_option(spec, facts):
    """Return status, customer-visible evidence, and a reason for the row."""
    version = release_tuple(facts.get("esxi_version"))
    if version is None:
        return Status.UNAVAILABLE, None, "无法确认对象所在的 ESXi 版本。"
    baseline = spec["versions"].get(str(version[0]))
    if baseline is None or version < tuple(baseline["minimum_version"]):
        return Status.NOT_APPLICABLE, None, "该版本不在此项安全配置指南的适用范围。"
    options = facts.get("vm_hardening_options" if spec["use_vm_default"] else "host_hardening_options")
    key = spec["key"]
    expected = baseline["recommended"]
    observed = {"配置参数": key, "ESXi 版本": facts["esxi_version"], "当前值": None, "推荐值": expected}
    if not isinstance(options, dict):
        return Status.UNAVAILABLE, observed, "高级参数未采集到。"
    if key in options:
        current = options[key]
        observed["当前值"] = current
    elif not spec["use_vm_default"]:
        return Status.NOT_APPLICABLE, observed, "该版本无此参数。"
    else:
        current = baseline.get("default")
        if current is None:
            observed["当前值"] = "未设置"
            return Status.UNAVAILABLE, observed, "资料未给出该版本的默认值。"
        shown = str(current).upper() if isinstance(current, bool) else str(current)
        observed["当前值"] = f"未设置（默认 {shown}）"
    actual = _typed(current, expected)
    if actual is None:
        return Status.UNAVAILABLE, observed, "参数值缺失或格式无法确认。"
    compare = {"eq": operator.eq, "ge": operator.ge, "le": operator.le}[baseline["comparison"]]
    if compare(actual, expected):
        return Status.PASSED, observed, "符合该版本的安全加固建议。"
    return Status.FAILED, observed, "当前设置与该版本的安全加固建议不同，请结合业务评估。"
