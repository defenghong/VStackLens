"""Synthetic boundary and evidence cases for the unified NSX/AVI grades."""
from datetime import timedelta

import pytest

from test_product_risk_policy import NOW, assessed, grades
from test_product_reports import source, target
from vstacklens.products.avi import _metric_rows
from vstacklens.products.reporting import build_integrated_report, product_report_view
from vstacklens.products.risk_summary import product_risk_view, with_product_summary
from vstacklens.products.support_lifecycle import general_support


@pytest.mark.parametrize("days,expected", [(-1, ["P1"]), (0, ["P2"]), (30, ["P2"]), (31, []), (90, [])])
def test_license_calendar_boundaries(days, expected):
    result = assessed("AVI-A6-LOCAL", {"licenses": [{"expiration_date": (NOW.date()+timedelta(days=days)).isoformat()}]})
    assert grades(result) == expected


@pytest.mark.parametrize("values,expected", [
    ({"assigned": False}, ["P1"]), ({"is_expired": True}, ["P1"]), ({"is_eval": True}, ["P2"]),
    ({"is_expired": False, "expiry": 0}, []), ({"is_expired": False}, []),
])
def test_license_missing_expiry_never_hides_known_expiry_nonallocation_or_trial(values, expected):
    result = assessed("nsx.licenses", {"licenses": [values]})
    assert grades(result) == expected
    if not expected:
        assert result["risk_assessment"]["state"] == "insufficient"


@pytest.mark.parametrize("days,expected", [(-1, ["P2"]), (0, ["P3"]), (365, ["P3"]), (366, [])])
def test_general_support_calendar(days, expected):
    date = (NOW.date()+timedelta(days=days)).isoformat()
    result = assessed("nsx.version", {"general_support": {"source": "offline test evidence", "end_date": date}})
    assert grades(result) == expected
    assert general_support("nsx", "3.2.4.0")["end_date"] == "2025-10-02"
    assert general_support("avi", "21.1.6")["end_date"] == "2024-12-31"
    assert not general_support("avi", "30.2.5")


@pytest.mark.parametrize("offset,expected", [(0, []), (4.99, []), (-5, ["P3"]), (59.99, ["P3"]), (-60, ["P2"])])
def test_ntp_offset_seconds(offset, expected):
    result = assessed("nsx.ntp", {"nodes": [{"offset_seconds": offset, "servers_present": True, "servers": ["192.0.2.1"]}]})
    assert grades(result) == expected


def test_known_ntp_service_and_syslog_failures_survive_partial_reads():
    ntp = assessed("nsx.ntp", {"nodes": [{"status": {"runtime_state": "STOPPED"}}]},
                   "insufficient_data", complete=False)
    assert grades(ntp) == ["P3"] and ntp["risk_assessment"]["limitations"]
    logs = assessed("nsx.syslog", {"nodes": [{"exporters": [], "exporters_present": True},
                                            {"exporters": [], "exporters_present": False}]}, complete=False)
    assert grades(logs) == ["P3"] and logs["risk_assessment"]["limitations"]
    avi = assessed("AVI-A8", {"alert_syslog_configuration": [], "alert_syslog_configuration_verified": True}, complete=False)
    assert grades(avi) == ["P3"]


@pytest.mark.parametrize("metric,value,expected", [
    ("cpu", 84.99, []), ("cpu", 85, ["P2"]), ("cpu", 90, ["P1"]),
    ("mem", 85, ["P2"]), ("mem", 90, ["P1"]), ("disk", 80, ["P3"]), ("disk", 90, ["P2"]),
])
def test_controller_resource_boundaries_and_partial_samples(metric, value, expected):
    raw = {"metrics": [{"metric_id": f"controller_stats.avg_{metric}_usage", "unit": "PERCENT",
                        "samples": [{"timestamp": NOW.isoformat(), "value": value},
                                    {"timestamp": (NOW-timedelta(minutes=5)).isoformat(), "value": 100}]}]}
    result = assessed("AVI-A3", raw, "insufficient_data", complete=False)
    assert grades(result) == expected
    assert result["risk_assessment"]["limitations"]


def test_three_metric_samples_are_complete_and_extra_points_are_bounded():
    start = NOW-timedelta(minutes=15)
    request = {"start": start.isoformat(), "stop": NOW.isoformat(), "step": 300, "limit": 3}
    series = {"header": {"name": "controller_stats.avg_cpu_usage"},
              "data": [{"timestamp": (start + timedelta(minutes=5*i)).isoformat(), "value": i} for i in range(3)]}
    row, = _metric_rows({"series": [series]}, "offline-id", request)
    assert row["returned_sample_count"] == 3 and row["missing_samples"] == 0 and row["complete"]
    series["data"].append({"timestamp": NOW.isoformat(), "value": 3})
    row, = _metric_rows({"series": [series]}, "offline-id", request)
    assert row["returned_sample_count"] == 3 and row["rejected_samples"] == 1 and not row["complete"]


def test_management_quorum_requires_confirmed_membership_and_states():
    states = ["DOWN", "DOWN", "UP"]
    nodes = [{"id": str(i), "runtime": {"mgmt_cluster_status": {"status": state}}} for i, state in enumerate(states)]
    values = {"actual_deployed_count": 3, "manager_membership_complete": True, "nodes": nodes}
    assert grades(assessed("nsx.cluster", values)) == ["P1"]
    values["manager_membership_complete"] = False
    assert grades(assessed("nsx.cluster", values)) == ["P2", "P2"]
    avi = assessed("AVI-A2", {"nodes_count": 3, "nodes": [{"uuid": "controller-1", "state": "CLUSTER_INACTIVE"}]})
    assert grades(avi) == ["P2"]


@pytest.mark.parametrize("states,complete,expected", [
    (["DOWN", "DOWN"], True, ["P1"]), (["DOWN", "UP"], True, ["P2"]),
    (["DOWN", "UNKNOWN"], True, ["P2"]), (["DOWN"], False, ["P2"]), ([], True, []),
])
def test_tunnel_levels_require_a_complete_roster_for_total_loss(states, complete, expected):
    value = {"transport_nodes": [{"transport_id": "node-1", "tunnel_inventory_complete": complete,
                                  "tunnels": [{"status": state} for state in states]}]}
    assert grades(assessed("nsx.uplink_tunnels", value)) == expected


def test_bgp_and_edge_total_partial_and_manual_disable():
    gateway = {"id": "gw", "tier": "t0", "locales_complete": True, "locales": [
        {"bgp_coverage_complete": True, "bgp_neighbors": [{"neighbor_address": "192.0.2.1"},
                                                         {"neighbor_address": "192.0.2.2", "enabled": False}],
         "bgp_status": [{"neighbor_address": "192.0.2.1", "connection_status": "OPEN_SENT"}]}]}
    assert grades(assessed("nsx.gateways", {"gateways": [gateway]})) == ["P1"]
    gateway["locales"][0]["bgp_coverage_complete"] = False
    assert grades(assessed("nsx.gateways", {"gateways": [gateway]})) == ["P2"]
    cluster = {"id": "edge-cluster", "members": [{"transport_node_id": "e1"}, {"transport_node_id": "e2"}],
               "member_status": [{"transport_node_id": "e1", "status": "DOWN"}, {"transport_node_id": "e2", "status": "DOWN"}]}
    assert grades(assessed("nsx.edge", {"clusters": [cluster]})) == ["P1"]
    cluster["member_status"][1]["status"] = "UP"
    assert grades(assessed("nsx.edge", {"clusters": [cluster]})) == ["P2"]


def test_avi_vs_and_se_and_unread_or_disabled_objects():
    assert grades(assessed("AVI-C2", {"runtime": {"state": "OPER_DOWN"}})) == ["P2"]
    assert grades(assessed("AVI-C4", {"runtime": {"state": "OPER_DOWN"}, "percent_ses_up": 50})) == ["P1"]
    assert grades(assessed("AVI-C2", {"runtime": {"state": "OPER_DOWN"},
                                    "configuration": {"enable_state": "SE_STATE_DISABLED"}})) == []
    assert grades(assessed("AVI-C5", {}, "not_deployed")) == []
    assert grades(assessed("AVI-C5", {"native_counts": {"num_servers_enabled": 3}}, "insufficient_data")) == []


@pytest.mark.parametrize("product,cid,state", [("nsx", "nsx.alarms", "OPEN"), ("avi", "AVI-A4", "ALERT_STATE_ON")])
def test_alarm_grades_and_native_evidence_share_report_and_summary(product, cid, state):
    t = target(product)
    from vstacklens.products.model import new_module
    module = new_module(t)
    state_key, severity_key = ("status", "severity") if product == "nsx" else ("state", "level")
    module["native_alerts"] = [
        {"id": "a", state_key: state, severity_key: "HIGH"},
        {"id": "b", state_key: state, severity_key: "WARNING"},
        {"id": "c", state_key: "UNKNOWN", severity_key: "CRITICAL"},
    ]
    check = assessed(cid, {"native_alerts": module["native_alerts"]}, "attention", product=product)
    check["sources"] = [source("/offline/alarms")]
    module["checks"] = [check]
    module["collection_state"] = "completed"
    report = build_integrated_report("grades", [t], [module], "告警验证")
    view = product_report_view(report)
    body = view["sections"][0]["body"]
    table = next(table for table in body["tables"] if table.get("role") == "native_alerts")
    assert table["columns"][2] == "设备级别"
    assert [row[2] for row in table["rows"]] == ["高", "警告", "严重"]
    assert [f["level"] for f in check["risk_assessment"]["findings"]] == ["P2", "P3"]
    assert report.product_modules[0]["native_alerts"][0][severity_key] == "HIGH"
    expected = {"P1": 0, "P2": 1, "P3": 1}
    assert view["overall"]["counts"] == product_risk_view([module])["counts"] == expected
    base = {"caliber": {"counts": {"P1": 0, "P2": 0, "P3": 0}, "problem_count": 0, "affected_total": 0}}
    assert with_product_summary(base, [module])["caliber"]["counts"] == expected



def test_avi_native_license_shape_and_inventory_parameters_reach_the_public_collector():
    from test_product_avi import FakeTransport, business_data, target
    from vstacklens.products.avi import collect_avi
    from vstacklens.products.model import SessionCredential

    data = business_data()
    data["local_license"] = {"licenses": [
        {"license_type": "AVI-TRIAL-20NODE-30DAY", "valid_until": "2026-01-01 00:00:00", "expired": True,
         "license_string": "offline-license-material-never-output"},
        {"license_type": "AVI-TRIAL-2NODE-0YR", "valid_until": "2049-01-01 00:00:00", "expired": False},
    ], "valid_until": ""}
    transport = FakeTransport(data)
    module = collect_avi(target(), SessionCredential("offline", "offline-secret"),
                         transport_factory=lambda *a, **k: transport)
    license_check = next(c for c in module["checks"] if c["check_id"] == "AVI-A6-LOCAL")
    assert grades(license_check) == ["P1", "P2"]
    assert [item["expiration_date"] for item in license_check["values"]["licenses"]] == ["2026-01-01", "2049-01-01"]
    assert "offline-license-material-never-output" not in str(module)
    inventory_calls = [call for call in transport.calls if call[0] == "GET" and call[1] in {"vs_inventory", "pool_inventory"}]
    assert len(inventory_calls) == 2
    assert all(call[3]["include"] == "config,runtime" and "fields" not in call[3] for call in inventory_calls)



def test_backup_failure_from_complete_component_survives_missing_other_history():
    value = {"history_data_incomplete": True, "component_history_complete": {"cluster_backup_statuses": True},
             "component_applicability": {"cluster_backup_statuses": {"state": "applicable"},
                                          "node_backup_statuses": {"state": "unknown"}},
             "latest_by_component": {"cluster_backup_statuses": {"success": False, "end_time": NOW.timestamp()}}}
    result = assessed("nsx.backup", value, "abnormal", complete=False)
    assert grades(result) == ["P2"]
    assert result["risk_assessment"]["limitations"]
