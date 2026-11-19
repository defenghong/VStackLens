"""Partial observations and schedule-aware backup acceptance cases."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from test_product_risk_policy import NOW, assessed, grades
from test_product_reports import source, target
from vstacklens.products.customer_report import overall_summary
from vstacklens.products.backup_schedule import avi_plan, nsx_plan
from vstacklens.products.model import finish_module, new_module
from vstacklens.products.reporting import build_integrated_report, product_report_view

FUTURE = (NOW+timedelta(days=400)).isoformat()


@pytest.mark.parametrize("cid,values", [
    ("nsx.services", {"services": [{"runtime_state": "RUNNING", "role_applicability": "confirmed_manager_appliance"}],
                      "unobserved_expected_services": [{"service": "http"}]}),
    ("nsx.cluster", {"actual_deployed_count": 3, "manager_membership_complete": True,
                     "nodes": [{"id": "one", "runtime": {"mgmt_cluster_status": {"status": "UP"}}}]}),
    ("nsx.backup", {"backup_enabled": True, "history_data_incomplete": False,
                    "latest_success": {"end_time": NOW.timestamp()}, "schedule": {}}),
    ("nsx.certificates", {"certificates": [{"id": "valid", "expires_at": FUTURE}, {"id": "missing"}]}),
    ("nsx.licenses", {"licenses": [{"expiry": FUTURE, "is_expired": False}, {"is_expired": False}]}),
    ("nsx.interfaces", {"interfaces": [{"id": "nic", "admin_status": "UP", "link_status": "UNKNOWN"}]}),
    ("nsx.edge", {"clusters": [{"id": "edge", "members": [{"transport_node_id": "one"}, {"transport_node_id": "two"}],
                                "member_status": [{"transport_node_id": "one", "status": "UP"},
                                                  {"transport_node_id": "two", "status": "UNKNOWN"}]}]}),
    ("nsx.gateways", {"gateways": [{"id": "gw", "locales": [{"bgp_status": [{"neighbor_address": "192.0.2.1",
                                                                                  "connection_status": "ESTABLISHED"}]}]}]}),
    ("nsx.uplink_tunnels", {"transport_nodes": [{"transport_id": "one", "tunnels": [{"status": "UP"}, {"status": "UNKNOWN"}]}]}),
    ("AVI-C8", {"profiles": [{"accepted_versions": [{"type": "SSL_VERSION_TLS1_2"}]}, {"accepted_versions": None}]}),
    ("AVI-C5", {"health_monitors": [{"uuid": "hm"}], "health_monitor_binding_observed": True}),
])
def test_known_normal_subset_passes_with_explicit_missing_details(cid, values):
    result = assessed(cid, deepcopy(values), "insufficient_data", complete=False)
    assert result["risk_assessment"]["state"] == "passed"
    assert result["risk_assessment"]["limitations"]
    assert grades(result) == []


@pytest.mark.parametrize("cid", ["nsx.services", "nsx.cluster", "nsx.backup", "nsx.certificates",
                                  "nsx.licenses", "nsx.version", "nsx.edge", "nsx.gateways",
                                  "nsx.uplink_tunnels", "AVI-C8", "AVI-C5", "AVI-C2"])
def test_no_evidence_remains_insufficient(cid):
    result = assessed(cid, {}, "insufficient_data", complete=False)
    assert result["risk_assessment"]["state"] == "insufficient" and not grades(result)


def test_partial_problem_keeps_grade_and_the_missing_scope():
    result = assessed("nsx.services", {"services": [{"runtime_state": "STOPPED",
                      "role_applicability": "confirmed_manager_appliance"}],
                      "unobserved_expected_services": [{"service": "manager"}]}, complete=False)
    assert grades(result) == ["P2"] and result["risk_assessment"]["limitations"]


def test_partial_results_flow_into_single_and_combined_reports_without_regrading_history():
    targets, modules = [], []
    for product, cid in (("nsx", "nsx.services"), ("avi", "AVI-A2")):
        t = target(product, product)
        m = new_module(t)
        values = ({"services": [{"runtime_state": "RUNNING", "role_applicability": "confirmed_manager_appliance"}],
                   "unobserved_expected_services": [{"service": "manager"}]} if product == "nsx" else
                  {"nodes_count": 3, "nodes": [{"uuid": "one", "state": "CLUSTER_ACTIVE"}]})
        c = assessed(cid, values, "insufficient_data", complete=False)
        c["sources"] = [source("/offline/known-scope")]
        m["checks"] = [c]
        targets.append(t)
        modules.append(finish_module(m))
    original = deepcopy(modules)
    for ts, ms in ((targets[:1], modules[:1]), (targets, modules)):
        report = build_integrated_report("partial", ts, ms, "部分资料验证")
        view = product_report_view(report)
        assert overall_summary(report)["products"]["checks"]["passed"] == len(ms)
        assert all(not item["limits"].endswith("资料不足。") for item in view["targets"])
        for section in view["sections"]:
            rows = [row for table in section["body"]["tables"] if table["title"] == "其他检查" for row in table["rows"]]
            assert rows and all(row[2] == "已读部分通过" for row in rows)
            assert any(word in rows[0][3] for word in ("部分", "未取得", "资料不足"))
    assert modules == original


def interval_values(seconds, age):
    return {"backup_enabled": True, "history_data_incomplete": False,
            "schedule": {"resource_type": "IntervalBackupSchedule", "seconds_between_backups": seconds},
            "latest_success": {"end_time": (NOW-age).timestamp()}}


@pytest.mark.parametrize("seconds,age,expected", [
    (3600, timedelta(hours=1, seconds=1), []),
    (3600, timedelta(hours=2), []),
    (3600, timedelta(hours=2, minutes=1), ["P2"]),
    (172800, timedelta(days=3), []),
    (172800, timedelta(days=3, minutes=1), ["P2"]),
])
def test_interval_uses_actual_duration_and_a_completion_grace(seconds, age, expected):
    result = assessed("nsx.backup", interval_values(seconds, age))
    assert grades(result) == expected
    evaluation, = result["values"]["backup_schedule_evaluation"]
    assert evaluation["grace_seconds"] == max(3600, seconds/2)
    assert "秒" not in evaluation["description"]
    if expected:
        assert all(word in result["risk_assessment"]["findings"][0]["fact"] for word in ("计划", "最近一次成功", "超过"))


def test_weekly_plan_respects_device_timezone_and_last_completed_slot():
    plan = nsx_plan({"resource_type": "WeeklyBackupSchedule", "days_of_week": list(range(7)),
                     "hour_of_day": 2, "minute_of_day": 0}, "Asia/Shanghai")
    now = datetime(2026, 11, 10, 16, tzinfo=timezone.utc)  # local Nov 11 midnight
    success = datetime(2026, 11, 9, 18, 13, tzinfo=timezone.utc)  # local Nov 10 02:13
    current = plan.evaluate(now, success)
    assert current["due_at"].startswith("2026-11-10T02:00") and not current["overdue"]
    old = plan.evaluate(now, success-timedelta(days=2))
    assert old["overdue"] and "每天 02:00" in plan.describe(old, now)
    assert "北京时间" in plan.describe(old, now)


def test_weekly_sunday_numbering_and_variable_intervals_do_not_mask_an_older_missed_slot():
    plan = nsx_plan({"resource_type": "WeeklyBackupSchedule", "days_of_week": [0, 1],
                     "hour_of_day": 2, "minute_of_day": 0}, "UTC")
    now = datetime(2026, 11, 9, 6, tzinfo=timezone.utc)  # Monday inside Monday grace
    result = plan.evaluate(now, datetime(2026, 11, 1, tzinfo=timezone.utc))
    assert result["overdue"] and result["due_at"].startswith("2026-11-02T02:00")
    assert plan.evaluate(now, datetime(2026, 11, 8, 3, tzinfo=timezone.utc))["overdue"] is False


def test_weekly_policy_reads_the_schedule_fields_and_preserves_missing_components():
    values = {"backup_enabled": True, "history_data_incomplete": False,
              "schedule": {"resource_type": "WeeklyBackupSchedule", "days_of_week": list(range(7)),
                            "hour_of_day": 2, "minute_of_day": 0},
              "schedule_timezone": "UTC",
              "component_applicability": {"cluster_backup_statuses": {"state": "applicable"},
                                           "node_backup_statuses": {"state": "unknown"}},
              "latest_by_component": {"cluster_backup_statuses": {"success": True, "end_time": (NOW-timedelta(days=3)).timestamp()}}}
    result = assessed("nsx.backup", values, complete=False)
    assert grades(result) == ["P2"]
    assert "每天 02:00" in result["risk_assessment"]["findings"][0]["fact"]
    assert result["risk_assessment"]["limitations"]


@pytest.mark.parametrize("seconds", [0, -1, True, float("inf"), "3600"])
def test_invalid_intervals_are_not_normalized_to_a_default(seconds):
    with pytest.raises(ValueError):
        nsx_plan({"resource_type": "IntervalBackupSchedule", "seconds_between_backups": seconds})


def test_timezone_and_dst_uncertainty_do_not_produce_an_invented_deadline():
    schedule = {"resource_type": "WeeklyBackupSchedule", "days_of_week": [0], "hour_of_day": 2, "minute_of_day": 30}
    with pytest.raises(ValueError):
        nsx_plan(schedule)
    with pytest.raises(ValueError):
        nsx_plan(schedule, "unknown-zone")
    plan = nsx_plan(schedule, "America/New_York")
    with pytest.raises(ValueError):
        plan.evaluate(datetime(2026, 3, 8, 20, tzinfo=timezone.utc), datetime(2026, 3, 1, tzinfo=timezone.utc))


@pytest.mark.parametrize("unit,frequency,days", [("MIN", 60, 1), ("HOUR", 2, 1), ("DAY", 2, 4), ("WEEK", 1, 11)])
def test_avi_scheduler_frequency_drives_success_deadlines(unit, frequency, days):
    values = {"automatic_backup_enabled": True, "backup_configuration_verified": True, "backup_history_complete": True,
              "configuration": [{"uuid": "config"}], "backup_schedules": [
                  {"uuid": "schedule", "enabled": True, "run_mode": "RUN_MODE_PERIODIC",
                   "frequency": frequency, "frequency_unit": "SCHEDULER_FREQUENCY_UNIT_"+unit}],
              "last_success": {"timestamp": (NOW-timedelta(days=days)).isoformat()}}
    result = assessed("AVI-A7", values)
    assert grades(result) == ["P2"]
    assert "秒" not in result["risk_assessment"]["findings"][0]["fact"]


def test_avi_daily_and_monthly_schedules_use_calendar_anchors():
    schedule = {"run_mode": "RUN_MODE_PERIODIC", "frequency": 1, "frequency_unit": "SCHEDULER_FREQUENCY_UNIT_DAY",
                "start_date_time": "2026-11-01T02:00:00+08:00"}
    plan = avi_plan(schedule)
    now = datetime(2026, 11, 11, 8, tzinfo=timezone.utc)
    result = plan.evaluate(now, datetime(2026, 11, 8, tzinfo=timezone.utc))
    assert "每天 02:00" in plan.describe(result, now) and result["overdue"]
    schedule.update(frequency_unit="SCHEDULER_FREQUENCY_UNIT_MONTH", start_date_time="2026-01-31T02:00:00Z")
    plan = avi_plan(schedule)
    now = datetime(2026, 3, 16, tzinfo=timezone.utc)
    result = plan.evaluate(now, datetime(2026, 2, 1, tzinfo=timezone.utc))
    assert result["due_at"].startswith("2026-02-28T02:00") and result["overdue"]


def test_avi_file_timestamps_cannot_become_successful_backup_results():
    from test_product_avi import basic_data, run, check
    data = basic_data()
    data["backup_config"] = [{"uuid": "backup-config"}]
    data["schedulers"] = [{"uuid": "scheduler", "backup_config_ref": "/api/backupconfiguration/backup-config",
                           "enabled": True, "run_mode": "RUN_MODE_PERIODIC", "frequency": 1,
                           "frequency_unit": "SCHEDULER_FREQUENCY_UNIT_DAY"}]
    data["backups"] = [{"uuid": "file", "timestamp": "2000-01-01T00:00:00Z", "success": True}]
    module, _ = run(data)
    backup = check(module, "AVI-A7")
    assert backup["risk_assessment"]["state"] == "passed" and grades(backup) == []
    assert backup["values"]["last_success"] is None
    assert backup["risk_assessment"]["limitations"]
    assert "每 1 天" in backup["values"]["backup_schedule_evaluation"][0]["description"]


def test_one_schedule_cannot_borrow_another_schedules_success():
    schedules = [{"uuid": key, "enabled": True, "run_mode": "RUN_MODE_PERIODIC",
                  "frequency": 1, "frequency_unit": "SCHEDULER_FREQUENCY_UNIT_DAY"} for key in ("one", "two")]
    values = {"automatic_backup_enabled": True, "backup_configuration_verified": True, "backup_history_complete": True,
              "configuration": [{"uuid": "config"}], "backup_schedules": schedules,
              "last_success": {"timestamp": (NOW-timedelta(hours=1)).isoformat(), "scheduler": {"uuid": "one"}}}
    result = assessed("AVI-A7", values)
    evaluations = result["values"]["backup_schedule_evaluation"]
    assert evaluations[0]["latest_success"] is not None and evaluations[1]["latest_success"] is None
    assert result["risk_assessment"]["state"] == "passed" and result["risk_assessment"]["limitations"]
