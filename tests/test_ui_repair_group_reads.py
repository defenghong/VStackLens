from contextlib import closing
from dataclasses import replace
import json

import pytest

from test_history_compare import (
    CUSTOMER_ID, SITE_ID, UUID_A, UUID_B, _add_asset, _add_environment_run, _add_rule_result, _prepare_db,
)
from vstacklens.application.environment_groups import read_environment_groups
from vstacklens.application.inspection_service import InspectionService
from vstacklens.db.connection import connect
from vstacklens.db.repositories import insert_report


@pytest.fixture
def grouped_history(tmp_path):
    db = _prepare_db(tmp_path)
    archives = ("vc-a.example", "vc-b.example")
    a, b = ("vc-" + host for host in archives)
    tasks = [
        ("old-a", archives[0], "2026-08-01T00:00:00Z", UUID_A),
        ("new-b", archives[1], "2026-09-01T00:00:00Z", UUID_A),
        ("replacement", archives[0], "2026-10-01T00:00:00Z", UUID_B),
        ("old-diagnostic", archives[0], "2026-11-01T00:00:00Z", UUID_A),
    ]
    for task, host, stamp, instance in tasks:
        _add_environment_run(db, task, host, stamp, instance_uuid=instance)
    with closing(connect(db)) as conn, conn:
        conn.execute("UPDATE vcenters SET host=? WHERE vcenter_id=?", (archives[0], b))
        for task, host, _, _ in tasks:
            owner = "vc-" + host
            _add_asset(conn, task, owner, "VirtualMachine", "vm-1", "asset")
            _add_rule_result(conn, task, owner, "VSL-VM-001", "VirtualMachine", "vm-1", "asset")
        diagnostic = json.dumps({"properties": {"collection_mode": "connection_failed"}})
        conn.execute(
            "UPDATE inventory_objects SET properties_json=? WHERE run_id=? AND object_type='vCenter'",
            (diagnostic, "old-diagnostic"),
        )
    groups = read_environment_groups(db)
    group = next(group for group in groups if group.instance_uuid == UUID_A)
    assert group.representative_id == a
    assert set(group.member_ids) == {a, b}
    service = InspectionService(config_path=tmp_path / "config.json", upgrade_compat_service=object())
    return service, db, group, a, b


def test_group_history_dashboard_and_trend_use_partitioned_run_ids(grouped_history):
    service, db, group, _, b = grouped_history
    history = service.list_report_history(db, environment_group=group, include_caliber=False)
    assert [row.run_id for row in history] == ["old-diagnostic", "new-b", "old-a"]
    latest = service.get_latest_valid_desktop_data(db, environment_group=group, include_trend=False)
    assert latest.run_id == "new-b" and latest.latest_environment_connection_failed
    assert [row.run_id for row in latest.recent_reports] == ["old-diagnostic", "new-b", "old-a"]
    with closing(connect(db)) as conn:
        trend = service._risk_trend(conn, run_id="new-b", include_early=True, environment_group=group)
    assert [point["run_id"] for point in trend] == ["old-a", "new-b"]
    assert not service.get_dashboard_data(db, run_id="replacement", environment_group=group).has_data
    assert {row.run_id for row in service.list_report_history(db, environment_id=b)} == {"new-b"}
    wrong_db = replace(group, db_path=db.with_name("other.db"))
    assert not service.list_report_history(db, environment_group=wrong_db)
    conflict = service.get_history_comparison(db, environment_id="other-archive", environment_group=group)
    assert conflict.state == "run_unavailable" and not conflict.run_options


def test_group_comparison_allows_same_instance_and_rejects_diagnostics_and_conflicting_uuid(grouped_history):
    service, db, group, _, _ = grouped_history
    pair = service.get_history_comparison(db, environment_group=group)
    assert (pair.state, pair.baseline_run_id, pair.comparison_run_id) == ("ready", "old-a", "new-b")
    assert [option.run_id for option in pair.run_options] == ["new-b", "old-a"]
    assert service.get_history_comparison(db, "old-a", "new-b").state == "environment_mismatch"
    for task in ("replacement", "old-diagnostic"):
        assert service.get_history_comparison(db, "old-a", task, environment_group=group).state == "run_unavailable"
    stale = replace(group, run_ids=(*group.run_ids, "replacement"))
    blocked = service.get_history_comparison(db, "old-a", "replacement", environment_group=stale)
    assert blocked.state == "environment_mismatch" and blocked.score.delta is None


def test_group_reports_require_registration_current_file_and_correct_task_order(grouped_history, tmp_path):
    service, db, group, a, b = grouped_history
    with closing(connect(db)) as conn, conn:
        for task, owner in (("old-a", a), ("new-b", b), ("replacement", a)):
            folder = tmp_path / task
            folder.mkdir()
            html = folder / "index.html"
            html.write_text("isolated artifact", encoding="utf-8")
            insert_report(conn, task, CUSTOMER_ID, SITE_ID, owner, str(html), report_type="html_package")
            insert_report(conn, task, CUSTOMER_ID, SITE_ID, owner, str(folder / "missing.pdf"), report_type="pdf")
            (folder / "not-registered.docx").write_bytes(b"fixture")
        conn.execute("UPDATE reports SET generated_at='2099-12-30' WHERE run_id='old-a'")
    rows = service.list_report_packages(db, environment_group=group)
    assert [item.run_id for item in rows] == ["new-b", "old-a"]
    assert all(item.report_path.name == "index.html" and item.report_type == "HTML 报告包" for item in rows)
