from contextlib import closing
from dataclasses import replace
import json

import pytest

from test_history_compare import (
    CUSTOMER_ID, SITE_ID, UUID_A, UUID_B, _add_asset, _add_environment_run, _add_rule_result, _prepare_db,
)
from vstacklens.application.environment_groups import read_environment_groups
from vstacklens.application.historical_view import read_historical_view
from vstacklens.application.inspection_service import InspectionService
from vstacklens.db.connection import connect
from vstacklens.db.repositories import insert_report


A = "vc-vc-a.example"
B = "vc-vc-b.example"


@pytest.fixture
def history(tmp_path, monkeypatch):
    db = _prepare_db(tmp_path)
    service = InspectionService(config_path=tmp_path / "config.json", upgrade_compat_service=object())
    for key in ("get_customer_caliber", "get_customer_caliber_summary", "list_platform_findings"):
        monkeypatch.setattr(service, key, lambda *_a, **_k: pytest.fail("historic read must not recalculate caliber"))
    _add_environment_run(db, "older", "vc-a.example", "2026-09-01T01:00:00Z", instance_uuid=UUID_A)
    _add_environment_run(db, "latest", "vc-a.example", "2026-10-01T01:00:00Z", instance_uuid=UUID_A)
    with closing(connect(db)) as conn, conn:
        for run in ("older", "latest"):
            _add_asset(conn, run, A, "VirtualMachine", "vm-key", run + "-vm")
            _add_rule_result(conn, run, A, "VSL-VM-001", "VirtualMachine", "vm-key", run + "-vm", risk_level="P1")
            evidence = {"current_value": run + "-observed", "expected_value": "当次建议值", "recommended_action_zh": "当次建议"}
            conn.execute("UPDATE rule_results SET evidence_json=? WHERE run_id=?", (json.dumps(evidence), run))
        conn.execute(
            "UPDATE inspection_runs SET risk_category_summary_json=? WHERE run_id='older'",
            (json.dumps({"P1": 1, "P2": 1, "P3": 0, "P4": 0}),),
        )
    group = next(group for group in read_environment_groups(db) if group.contains("older"))
    return service, db, group


def test_history_without_report_preserves_recorded_level_evidence_and_totals(history):
    service, db, group = history
    view = read_historical_view(service, db, "older", environment_group=group)
    assert view.run_id == "older" and view.model["historical_source"] == "rule_results"
    assert view.model["health_label"] == "早期巡检"
    assert view.model["caliber"]["problem_count"] == 2 and view.model["caliber"]["affected_total"] is None
    assert view.risk_items[0].risk_level == "P1"
    assert view.risk_items[0].current_observed == "older-observed"
    assert view.risk_items[0].remediation == "当次建议"
    assert {asset.object_name for asset in view.asset_items} == {"older-vm", "vcenter-root"}
    assert view.model["trends"] == []


def test_history_prefers_verified_published_caliber(history, tmp_path):
    service, db, group = history
    path = tmp_path / "inspection_result.json"
    item = {"rule_id": "VSL-VM-001", "risk_level": "P2", "category_id": "frozen-group",
            "object_type": "VirtualMachine", "object_key": "vm-key", "object_name": "older-vm"}
    category = {"category_id": "frozen-group", "title": "保存的合类名称", "priority": "P2",
                "affected_objects": [item.copy()], "affected_object_count": 1}
    frozen = {"run_id": "older", "state": "complete", "counts": {"P1": 0, "P2": 1, "P3": 0},
              "health": {"label": "存在整改事项"}, "problem_count": 1, "affected_total": 1,
              "categories": [category], "findings": [item], "non_reported": []}
    payload = {"report_info": {"run_id": "older"}, "customer_caliber": frozen}
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    with closing(connect(db)) as conn, conn:
        insert_report(conn, "older", CUSTOMER_ID, SITE_ID, A, str(path), report_type="json")
    view = read_historical_view(service, db, "older", environment_group=group)
    assert view.model["historical_source"] == "saved_report" and view.model["caliber"] == frozen
    assert [(item.title, item.risk_level) for item in view.risk_items] == [("保存的合类名称", "P2")]
    payload["report_info"]["run_id"] = "latest"
    path.write_text(json.dumps(payload), encoding="utf-8")
    restored = read_historical_view(service, db, "older", environment_group=group)
    assert restored.model["historical_source"] == "rule_results"


def test_history_validates_scope_uuid_final_state_and_deleted_tasks(history):
    service, db, group = history
    assert read_historical_view(service, db, "older") is None
    assert read_historical_view(service, db, "older", environment_id=B) is None
    assert read_historical_view(service, db, "older", environment_group=replace(group, instance_uuid=UUID_B)) is None
    with closing(connect(db)) as conn:
        for state, stage in [("failed", "failed"), ("cancelled", "cancelled"), ("success", "connection_failed")]:
            conn.execute("UPDATE inspection_runs SET run_status=?,current_stage=? WHERE run_id='older'", (state, stage))
            conn.commit()
            assert read_historical_view(service, db, "older", environment_group=group) is None
    assert read_historical_view(service, db, "absent", environment_group=group) is None


def test_successful_partial_history_retains_available_side(history):
    service, db, group = history
    with closing(connect(db)) as conn:
        conn.execute("DELETE FROM inventory_objects WHERE run_id='older'")
        conn.commit()
        checks = read_historical_view(service, db, "older", environment_group=group)
        assert checks.risk_items and not checks.model["has_asset_records"] and checks.model["has_recorded_checks"]
        conn.execute("DELETE FROM rule_results WHERE run_id='older'")
        conn.commit()
        assert read_historical_view(service, db, "older", environment_group=group) is None
        _add_asset(conn, "older", A, "VirtualMachine", "only-vm", "inventory-only")
        conn.commit()
        assets = read_historical_view(service, db, "older", environment_group=group)
        assert assets.asset_items and assets.model["has_asset_records"] and not assets.model["has_recorded_checks"]
        assert assets.model["caliber"]["problem_count"] is None


def test_historical_products_link_only_to_original_standard_task(history):
    service, db, group = history

    def combined(key, standard, target, owner):
        return {
            "run_id": key, "customer_id": owner,
            "target_runs": [{"product": "vcenter", "target_id": target, "legacy_run_id": standard}],
            "modules": [{"product": "nsx", "target_id": key}],
        }

    runs = {
        "new": combined("new", "latest", A, CUSTOMER_ID),
        "different": combined("different", "older", B, CUSTOMER_ID),
        "foreign": combined("foreign", "older", A, "foreign-customer"),
        "same": combined("same", "older", A, CUSTOMER_ID),
    }
    view = read_historical_view(service, db, "older", environment_group=group, products={"runs": runs})
    assert view.model["integrated_run_id"] == "same"
    assert view.model["product_modules"] == [{"product": "nsx", "target_id": "same"}]


def test_raw_observations_do_not_apply_todays_exclusion_or_bridge_lists(history):
    service, db, group = history
    with closing(connect(db)) as conn, conn:
        _add_rule_result(conn, "older", A, "VSL-VM-002", "VirtualMachine", "vm-key", "older-vm", risk_level="P2")
        _add_rule_result(conn, "older", A, "VSL-DS-020", "Datastore", "ds-key", "older-store", risk_level="P3")
    view = read_historical_view(service, db, "older", environment_group=group)
    levels = {row.rule_id: row.risk_level for row in view.risk_items if not row.non_report_reason}
    assert levels == {"VSL-VM-001": "P1", "VSL-VM-002": "P2", "VSL-DS-020": "P3"}
    assert all(row["recorded_observation"] for row in view.model["caliber"]["categories"])
    assert view.model["caliber"]["problem_count"] == 2
