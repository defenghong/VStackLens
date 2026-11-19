from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Any

from vstacklens.core.enums import DataQuality, RuleResultStatus
from vstacklens.inventory.canonical_models import CanonicalObject
from vstacklens.rules.schema import RuleDefinition


def major_release(version: Any) -> str | None:
    pattern = r"(\d+\.\d+)(?:\.\d+)*(?:\s*U\d+[a-z]?|-\d+(?:\.\d+)*)?"
    match = re.fullmatch(pattern, str(version or "").strip(), re.IGNORECASE)
    return match[1] if match else None


def esxi_version_groups(hosts: list[CanonicalObject]) -> list[CanonicalObject]:
    grouped: dict[str, list[CanonicalObject]] = {}
    targets = []
    for host in hosts:
        release = major_release(host.properties.get("esxi_version"))
        if release is None:
            targets.append(host)
        else:
            grouped.setdefault(release, []).append(host)

    for release, members in grouped.items():
        name = f"ESXi {release}（{len(members)} 台主机）"
        collected_dates = {_parse_date(item.properties.get("lifecycle_collection_date")) for item in members}
        collected = next(iter(collected_dates)) if len(collected_dates) == 1 else None
        targets.append(CanonicalObject(
            object_type="HostSystem", object_key=f"esxi-lifecycle:{release}", object_name=name, object_path=name,
            properties={
                "esxi_version": release,
                "lifecycle_collection_date": collected.isoformat() if collected else None,
                "lifecycle_host_names": sorted(item.object_name for item in members),
            },
        ))
    return targets


def _parse_date(value: Any) -> date | None:
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def _one_year_before(value: date) -> date:
    try:
        return value.replace(year=value.year - 1)
    except ValueError:  # February 29 is represented by February 28 in the previous year.
        return value.replace(year=value.year - 1, day=28)


def _upgrade_target(version: str | None, collected: date, releases: Mapping[str, Any]) -> str | None:
    if version is None:
        return None
    current = tuple(int(part) for part in version.split("."))
    candidates = []
    for label, release in releases.items():
        candidate = major_release(label)
        if candidate is None or not isinstance(release, Mapping):
            continue
        order = tuple(int(part) for part in candidate.split("."))
        end = _parse_date(release.get("general_support_end"))
        if order > current and end and collected < _one_year_before(end):
            candidates.append((order, candidate))
    return min(candidates)[1] if candidates else None


class VsphereLifecyclePlugin:
    name = "vsphere_lifecycle"

    def execute(
        self, rule: RuleDefinition, target: CanonicalObject, parameters: Mapping[str, Any], resolve_risk: Any,
    ) -> dict[str, Any]:
        product = "ESXi" if target.object_type == "HostSystem" else "vCenter"
        props = target.properties
        version = major_release(props.get("esxi_version" if product == "ESXi" else "version"))
        collected = _parse_date(props.get("lifecycle_collection_date"))
        releases = parameters.get("lifecycle_releases") or {}
        release = releases.get(version) or {}
        end = _parse_date(release.get("general_support_end"))
        guidance = _parse_date(release.get("technical_guidance_end"))
        hosts = props.get("lifecycle_host_names") or []
        name = f"{product} {version}" if version else product
        subject = f"{name}（{len(hosts)} 台主机）" if hosts else f"{name} "
        status, quality, risk = RuleResultStatus.UNAVAILABLE, DataQuality.MISSING, None
        summary = f"{subject}的一般支持期限资料不足。"
        recommendation = rule.report_fields.remediation_zh
        if end is not None and collected is not None:
            quality = DataQuality.COMPLETE
            warning_start = _one_year_before(end)
            if collected < warning_start:
                status = RuleResultStatus.PASSED
                summary = f"{subject}的一般支持将于 {end} 结束，距本次巡检超过一年。"
            else:
                status = RuleResultStatus.FAILED
                expired = collected > end
                risk = resolve_risk(rule, {"lifecycle_expired": expired}).value
                upgrade = _upgrade_target(version, collected, releases)
                if upgrade:
                    recommendation = f"建议核对兼容性，规划升级到 {upgrade}。"
                if expired:
                    summary = f"{subject}已于 {end} 结束一般支持。{recommendation}"
                else:
                    remaining = "正好一年" if collected == warning_start else "不足一年"
                    summary = f"{subject}将于 {end} 结束一般支持，距本次巡检{remaining}。{recommendation}"
        detail = {
            "lifecycle_version": version, "lifecycle_collection_date": collected.isoformat() if collected else None,
            "general_support_end": end.isoformat() if end else None,
            "technical_guidance_end": guidance.isoformat() if guidance else None,
        }
        if hosts:
            detail.update(lifecycle_host_count=len(hosts), lifecycle_host_names=hosts)
        return {
            "result_status": status, "risk_level": risk, "data_quality": quality,
            "observed_value": version, "expected_value": rule.evidence_schema.get("expected_value"), "error_message": None,
            "evidence": {
                "evidence_summary_zh": summary, "fault_detail": summary, "observed_detail": detail,
                "affected_components": hosts or [target.object_name], "recommended_action_zh": recommendation,
                "lifecycle_sources": release.get("sources"),
            },
        }
