"""Read one completed task for desktop browsing, without rerunning its judgments."""
from __future__ import annotations

from collections import defaultdict
from concurrent.futures import CancelledError
from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3

from vstacklens.application.home_view import _home_sections, build_from_records
from vstacklens.application.inspection_service import CheckEvidenceItem, PlatformAssetItem, PlatformFindingItem
from vstacklens.application.report_names import archive_address, environment_display_name, read_identity
from vstacklens.db.inspection_scope import NON_DIAGNOSTIC_RUN, run_scope
from vstacklens.db.repositories import actionable_risk_total
from vstacklens.reports.customer_caliber import projected_findings
from vstacklens.reports.customer_names import customer_issue_name, hide_rule_ids
from vstacklens.reports.history_compare import INSTANCE_UUID_PATTERN
from vstacklens.reports.rule_provenance import recorded_rule


@dataclass(slots=True)
class HistoricalView:
    run_id: str
    timestamp: str
    model: dict
    risk_items: list[PlatformFindingItem]
    asset_items: list[PlatformAssetItem]
    asset_records: list[dict]
    evidence_items: list[CheckEvidenceItem]


def _object(raw):
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}")
    except (ValueError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def _checkpoint(cancelled):
    if cancelled():
        raise CancelledError()


def _finding_item(service, saved, *, title, category_id="", excluded=""):
    evidence = _object(saved.get("evidence", saved.get("evidence_json")))
    definition = recorded_rule({**saved, "evidence": evidence})
    current = saved.get("observed_value", saved.get("current_value"))
    expected = saved.get("expected_value", saved.get("expected_value"))
    view = service._platform_finding_from_row({
        **saved,
        "finding_id": saved.get("finding_id") or saved.get("result_id") or "",
        "title": title,
        "rule_name": title,
        "evidence_json": json.dumps(evidence, ensure_ascii=False),
        "raw_json": json.dumps(_object(saved.get("raw_evidence", saved.get("raw_json"))), ensure_ascii=False),
        "definition_json": json.dumps(definition, ensure_ascii=False),
        "last_seen_at": saved.get("evaluated_at") or evidence.get("collected_at") or "",
        "status": saved.get("result_status") or saved.get("status") or "failed",
        "observed_value": current,
        "expected_value": expected,
    })
    view.rule_name = title
    view.title = title
    view.category_id = category_id
    view.non_report_reason = excluded
    view.remediation = evidence.get("recommended_action_zh") or saved.get("remediation_zh") or view.remediation
    return view


def _frozen_caliber(conn, task, service, cancelled):
    """Use the published caliber itself. Replaying a model could change its historic presentation."""
    rows = conn.execute(
        """SELECT file_path FROM reports WHERE run_id=? AND vcenter_id=? AND customer_id=?
             AND report_type='json' AND report_status='success' ORDER BY COALESCE(generated_at,created_at) DESC""",
        (task["run_id"], task["vcenter_id"], task["customer_id"]),
    )
    for row in rows:
        _checkpoint(cancelled)
        path = Path(row["file_path"] or "")
        if path.suffix.lower() != ".json" or str(path).startswith(("\\\\", "//")) or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data["report_info"]["run_id"] != task["run_id"]:
                continue
            caliber = data["customer_caliber"]
            if caliber.get("run_id", task["run_id"]) != task["run_id"]:
                continue
            if not all(isinstance(caliber.get(key), list) for key in ("categories", "findings", "non_reported")):
                continue
            items = []
            for saved in [*projected_findings(caliber), *caliber["non_reported"]]:
                title = hide_rule_ids(saved.get("title") or customer_issue_name(saved.get("rule_id")))
                items.append(_finding_item(
                    service, saved, title=title, category_id=saved.get("category_id", ""),
                    excluded=saved.get("non_report_reason", ""),
                ))
            return caliber, items
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            continue
    return None


def _recorded_results(task, rows, service, evaluated):
    """Group saved observations for browsing without recalculating customer counts or health."""
    counts = _object(task["risk_category_summary_json"]) if evaluated else {}
    valid_counts = all(type(counts.get(level)) is int and counts[level] >= 0 for level in ("P1", "P2", "P3"))
    groups = {}
    seen = defaultdict(set)
    items = []
    for row in rows:
        if row["result_status"] != "failed":
            continue
        saved = dict(row)
        evidence = _object(saved["evidence_json"])
        definition = recorded_rule({**saved, "evidence": evidence})
        original = (definition.get("report_fields") or {}).get("title_zh") or evidence.get("title_zh")
        title = hide_rule_ids(original) if original else customer_issue_name(saved["rule_id"], saved.get("rule_name"))
        priority = saved["risk_level"]
        excluded = str(evidence.get("non_report_reason") or "")
        if not excluded and priority == "P4":
            excluded = "P4"
        elif not excluded and priority not in {"P1", "P2", "P3"}:
            excluded = "资料不足"
        key = f"recorded:{saved['rule_id']}:{priority}"
        item = _finding_item(service, saved, title=title, category_id=key, excluded=excluded)
        items.append(item)
        if excluded:
            continue
        group = groups.setdefault(key, {
            "category_id": key, "title": title, "priority": priority, "rule_ids": [saved["rule_id"]],
            "affected_object_count": 0, "affected_objects": [], "remediation_zh": item.remediation,
            "recorded_observation": True,
        })
        identity = (saved["object_type"], saved["object_key"])
        if identity not in seen[key]:
            seen[key].add(identity)
            group["affected_objects"].append({
                "object_type": identity[0], "object_key": identity[1], "object_name": saved["object_name"],
            })
            group["affected_object_count"] = len(seen[key])
    caliber = {
        "run_id": task["run_id"], "state": "legacy" if task["early"] else "recorded",
        "health": {"label": "早期巡检" if task["early"] else "资料不足"},
        "counts": counts if valid_counts else {},
        "problem_count": actionable_risk_total(counts) if valid_counts else None,
        "affected_total": None,
        "categories": sorted(groups.values(), key=lambda group: (group["priority"], group["title"])),
    }
    return caliber, items


def _linked_products(model, products, task):
    model["product_modules"] = []
    for combined in (products or {}).get("runs", {}).values():
        if not combined or combined.get("customer_id", task["customer_id"]) != task["customer_id"]:
            continue
        modules = combined.get("modules", [])
        centers = [item for item in combined.get("target_runs", []) if item.get("product") == "vcenter"]
        if any(center.get("legacy_run_id") for center in centers):
            linked = any(
                item.get("legacy_run_id") == task["run_id"] and item.get("target_id") == task["vcenter_id"]
                for item in centers
            )
        else:
            linked = any(
                (check.get("values") or {}).get("legacy_run_id") == task["run_id"]
                for item in modules if item.get("product") == "vcenter"
                and item.get("target_id", task["vcenter_id"]) == task["vcenter_id"]
                for check in item.get("checks", [])
            )
        if linked:
            model["integrated_run_id"] = combined["run_id"]
            model["product_modules"] = [item for item in modules if item.get("product") in {"nsx", "avi"}]
            return


def read_historical_view(
    service, db_path, run_id, *, environment_group=None, environment_id=None, products=None, cancelled=lambda: False
) -> HistoricalView | None:
    path = Path(db_path).resolve()
    if not run_id or not path.is_file() or (environment_group is None and not environment_id):
        return None
    _checkpoint(cancelled)
    predicate, parameters = run_scope(path, environment_id, environment_group)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        task = conn.execute(
            f"""
            SELECT r.run_id,r.vcenter_id,r.customer_id,r.risk_category_summary_json,r.asset_summary_json,
                   COALESCE(r.finished_at,r.updated_at,r.created_at) stamp,v.name,v.host,v.port,
                   EXISTS(SELECT 1 FROM rule_results rr WHERE rr.run_id=r.run_id
                          AND json_type(CASE WHEN json_valid(rr.evidence_json) THEN rr.evidence_json END,
                                        '$.rule_snapshot') IS NULL
                          AND json_type(CASE WHEN json_valid(rr.raw_json) THEN rr.raw_json END,
                                        '$.rule_snapshot') IS NULL) early
            FROM inspection_runs r JOIN vcenters v ON v.vcenter_id=r.vcenter_id
            WHERE ({predicate}) AND r.run_id=? AND LOWER(r.run_status) IN ('success','completed')
              AND LOWER(COALESCE(r.current_stage,'')) NOT IN ('cancelled','canceled','failed')
              AND ({NON_DIAGNOSTIC_RUN})
            """,
            (*parameters, run_id),
        ).fetchone()
        if task is None:
            return None
        owner = (run_id, task["vcenter_id"], task["customer_id"])
        asset_rows = conn.execute(
            """SELECT run_id,object_type,object_key,object_name,path,properties_json FROM inventory_objects
               WHERE run_id=? AND vcenter_id=? AND customer_id=? ORDER BY object_type,object_name""",
            owner,
        ).fetchall()
        uuids = {
            row["object_key"].lower() for row in asset_rows
            if row["object_type"] == "vCenter" and INSTANCE_UUID_PATTERN.fullmatch(row["object_key"] or "")
        }
        if environment_group is not None and environment_group.instance_uuid:
            uuids.add(environment_group.instance_uuid.lower())
        if len(uuids) > 1:
            return None
        _checkpoint(cancelled)
        statuses = dict(conn.execute(
            """SELECT result_status,COUNT(*) FROM rule_results WHERE run_id=? AND vcenter_id=? AND customer_id=?
               GROUP BY result_status""", owner,
        ).fetchall())
        if not asset_rows and not statuses:
            return None
        evaluated = bool(statuses.get("passed") or statuses.get("failed"))
        evidence_ids = tuple(sorted(service.CERTIFICATE_LICENSE_RULE_IDS))
        marks = ",".join("?" for _ in evidence_ids)
        rule_rows = conn.execute(
            f"""SELECT rr.* FROM rule_results rr WHERE run_id=? AND vcenter_id=? AND customer_id=?
                  AND (result_status='failed' OR rule_id IN ({marks}))
                ORDER BY risk_level,rule_id,object_type,object_name""",
            (*owner, *evidence_ids),
        ).fetchall()
        cached = _frozen_caliber(conn, task, service, cancelled)
        caliber, risks = cached if cached is not None else _recorded_results(task, rule_rows, service, evaluated)
        records = []
        assets = []
        evidence_items = []
        for row in asset_rows:
            _checkpoint(cancelled)
            payload = _object(row["properties_json"])
            props = _object(payload.get("properties", payload))
            data = dict(row)
            data["properties_json"] = json.dumps(props, ensure_ascii=False)
            assets.append(service._platform_asset_from_row(data))
            records.append({**data, "properties": props})
        for row in rule_rows:
            if row["rule_id"] in evidence_ids:
                data = dict(row)
                evidence = _object(data["evidence_json"])
                definition = recorded_rule({**data, "evidence": evidence})
                data["definition_json"] = json.dumps(definition, ensure_ascii=False)
                data["rule_name"] = customer_issue_name(data["rule_id"])
                evidence_items.append(service._check_evidence_from_row(data))
    _checkpoint(cancelled)
    model = build_from_records(records, caliber=caliber, evidence=evidence_items, timestamp=task["stamp"])
    model = _home_sections(model)
    identity = read_identity(task["asset_summary_json"])
    address = archive_address(task["host"], task["port"])
    display_name = identity["environment_display_name"] if identity else environment_display_name(task["name"], address)
    model.update(
        has_data=True, environment_id=task["vcenter_id"], run_id=run_id, timestamp=task["stamp"],
        environment_name=display_name,
        has_asset_records=bool(records), has_recorded_checks=bool(statuses), has_evaluated_checks=evaluated,
        historical_source="saved_report" if cached is not None else "rule_results",
    )
    _linked_products(model, products, task)
    return HistoricalView(run_id, task["stamp"], model, risks, assets, records, evidence_items)
