"""Read the report's customer presentation from one already selected task."""
from __future__ import annotations

from collections import defaultdict
from types import SimpleNamespace


def customer_risk_projection(model, records):
    from vstacklens.reports.customer_caliber import projected_findings
    from vstacklens.reports.customer_view import build_problem_display

    run_id = model.get("run_id")
    caliber = model.get("vcenter_caliber", model.get("caliber")) or {}
    if not run_id or caliber.get("run_id", run_id) != run_id:
        return {}
    details = defaultdict(list)
    for record in records:
        if isinstance(record, dict) and record.get("object_type"):
            details[record["object_type"]].append(record)
    # build_problem_display accepts a report-shaped reader. No rule execution
    # or ensure_report call may replace the selected task's saved categories.
    report = SimpleNamespace(
        customer_caliber=caliber, asset_inventory={"details": dict(details)}, remediation_plan=[],
        vsan_summary=model.get("vsan_summary") or {},
    )
    try:
        projected = projected_findings(caliber)
    except (KeyError, TypeError, ValueError):
        projected = []
    categories = {}
    missing = []
    for category in caliber.get("categories") or []:
        key = category["category_id"]
        sources = [row for row in caliber.get("findings", []) if row.get("category_id") == key]
        findings = [row for row in projected if row.get("category_id") == key]
        try:
            categories[key] = build_problem_display(report, category, sources, findings)
        except (AttributeError, KeyError, TypeError, ValueError):
            # The page explains that the report text is unavailable. Raw task
            # records remain available; it must not invent substitute judgments.
            missing.append(key)
    return {
        "run_id": run_id, "timestamp": model.get("timestamp"), "categories": categories,
        "problem_count": caliber.get("problem_count"), "affected_total": caliber.get("affected_total"),
        "missing_categories": missing,
    }


def customer_risk_views(model, records, historical_view=None, *, cached=None):
    latest = (cached or {}).get(model.get("run_id")) or customer_risk_projection(model, records)
    by_run = {latest["run_id"]: latest} if latest else {}
    if historical_view is not None and hasattr(historical_view, "model") and hasattr(historical_view, "asset_records"):
        past = customer_risk_projection(historical_view.model, historical_view.asset_records)
        if past:
            by_run[past["run_id"]] = past
    return by_run
