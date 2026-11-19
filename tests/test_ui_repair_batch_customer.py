from dataclasses import replace
from types import SimpleNamespace
import json
import sqlite3

import pytest

from test_stage3_batch_inspection import setup
from test_stage4_scheduled_inspection import Clock
from vstacklens.application.inspection_service import InspectionCancelledError
from vstacklens.application.scheduled_inspection import ScheduledInspectionService


def stop_at_standard_entry(batch, observed):
    def record(config, *args, **kwargs):
        observed.append((config.environment_id, config.customer_name))
        raise InspectionCancelledError("已核对离线请求")

    batch.service_factory = lambda: SimpleNamespace(run_vcenter_inspection=record)


def public_settings(db, key):
    with sqlite3.connect(db) as connection:
        row = connection.execute(
            "SELECT settings_json FROM standard_batches WHERE batch_id=?", (key,)
        ).fetchone()
    return json.loads(row[0])


def test_batch_uses_target_customer_ignores_frozen_name_and_preserves_identity(setup):
    """Stored/global display names never override the target's own customer."""
    single, batch, settings, ids, credentials, _ = setup
    observed = []
    stop_at_standard_entry(batch, observed)
    job = batch.submit([ids[0]], credentials, replace(settings, customer_name="批量报告客户"))
    config = single.load_config()
    config.customer_name = "后续巡检的客户"
    single.save_config(config)
    result = batch.run(job)
    assert result["state"] == "cancelled"
    assert public_settings(settings.db_path, job)["customer_name"] == "批量报告客户"
    assert observed == [(ids[0], "离线客户0")]
    assert result["items"][0]["target"]["customer_name"] == "离线客户0"
    assert not batch._credentials


@pytest.mark.parametrize("name", ["", None, "旧计划客户"])
def test_plan_uses_target_customer_ignoring_empty_missing_or_legacy_settings(setup, name):
    """Public settings retain their value; execution always uses the target."""
    _, batch, settings, ids, credentials, _ = setup
    clock = Clock()
    manager = ScheduledInspectionService(
        settings.db_path, batch_manager=batch, clock=clock.now, monotonic=clock.monotonic
    )
    observed = []
    stop_at_standard_entry(batch, observed)
    try:
        plan = manager.save_plan(name="离线计划", environment_ids=[ids[0]], settings=replace(settings, customer_name=name))
        assert manager.tick() is None
        manager.authorize(plan["schedule_id"], {ids[0]: credentials[ids[0]]}, consent=True)
        clock.advance(2)
        trigger = manager.tick()
        assert trigger is not None
        public = public_settings(settings.db_path, trigger.batch_id)
        if name is None:
            assert "customer_name" not in plan["settings"] and "customer_name" not in public
        else:
            assert plan["settings"]["customer_name"] == public["customer_name"] == name
        manager.run_trigger(trigger)
        assert observed == [(ids[0], "离线客户0")]
        assert not batch._credentials
    finally:
        manager.finish_shutdown()
