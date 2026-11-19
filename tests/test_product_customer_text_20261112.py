"""Customer copy is readable while engineering data and grades stay intact."""
import json
from copy import deepcopy
import re

from test_product_nsx import FakeTransport as NsxTransport, target as nsx_target
from test_product_avi import FakeTransport as AviTransport, business_data, target as avi_target
from vstacklens.products.model import SessionCredential
from vstacklens.products import avi, nsx
from vstacklens.products.reporting import build_integrated_report, product_report_view, build_product_evidence, validate_product_coverage
from vstacklens.products.native_alerts import group_native_alerts

FORBIDDEN = re.compile(r"service_states|UNKNOWN|SSL_CERTIFICATE_GOOD|请求窗口|响应证据|取数值|配置事实|单项观察|字段语义|X509 DER|days_until_expire")


def text_fields(module):
    for check in module["checks"]:
        yield check["summary"]
        yield check.get("recommendation", "")
        yield check.get("basis", "")
        yield from check.get("limitations", [])
        saved = check.get("risk_assessment", {})
        yield from saved.get("limitations", [])
        for finding in saved.get("findings", []):
            yield finding["fact"]
            yield finding["recommendation"]


def test_public_collectors_save_readable_copy_and_actionable_missing_information():
    nsx_transport = NsxTransport()
    nsx_module = nsx.collect_nsx(nsx_target(), SessionCredential("offline", "offline-secret"), transport_factory=nsx_transport)
    avi_transport = AviTransport(business_data())
    avi_module = avi.collect_avi(avi_target(), SessionCredential("offline", "offline-secret"),
                                 transport_factory=lambda *a, **k: avi_transport)
    for module in (nsx_module, avi_module):
        for text in text_fields(module):
            assert not FORBIDDEN.search(text), text
        for check in module["checks"]:
            if check["status"] in {"insufficient_data", "collection_failed", "permission_denied"}:
                assert check.get("recommendation") and check["recommendation"] != "资料不足"
    # The metadata remains available for developers, with its original keys.
    assert "requested_window" in str(avi_module)
    assert "missing_required_fields" in str(avi_module)


def test_grouped_alert_body_preserves_all_evidence_and_the_existing_assessment():
    t = avi_target()
    transport = AviTransport(business_data())
    transport.data["alerts"] = [
        {"uuid": str(i), "name": "System-SE-Alert-" + str(i), "obj_name": "Service Engine 节点",
         "event_id": "SE_DOWN", "events": [{"event_id": "SE_DOWN"}],
         "state": "ALERT_STATE_ON", "level": "ALERT_HIGH", "timestamp": 1790000000+i}
        for i in range(40)]
    module = avi.collect_avi(t, SessionCredential("offline", "offline-secret"),
                             transport_factory=lambda *a, **k: transport)
    original = deepcopy(module)
    report = build_integrated_report("group", [t], [module], "告警汇总验证")
    view = product_report_view(report)
    table = next(table for table in view["sections"][0]["body"]["tables"] if table.get("role") == "native_alerts")
    assert len(table["rows"]) == 1 and table["record_total"] == 40
    assert table["rows"][0][2:4] == ["高", "40 条"]
    assert "\n最近发生：" in table["rows"][0][4]
    assert "\\\\n" not in table["rows"][0][4]
    assert "System-SE-Alert" not in json.dumps(table, ensure_ascii=False)
    assert len(group_native_alerts(module)[0]["ordinals"]) == 40
    evidence = build_product_evidence(report)
    assert len([entry for entry in evidence["record_index"] if entry["kind"] == "native_alert"]) == 40
    validate_product_coverage(report, view, evidence)
    assert module == original



def test_pdf_keeps_five_group_representatives_and_other_formats_retain_all_groups():
    from test_product_manager_reporting import fixture
    from vstacklens.reports.pdf_report import PdfReportEngine

    alerts = [{"uuid": str(index), "name": f"设备告警类别{index}", "state": "ALERT_STATE_ON",
               "level": "ALERT_LOW", "description": f"第{index}类提醒，请在告警页面核对。"}
              for index in range(7)]
    report = fixture("avi", alerts=alerts)
    original = deepcopy(report.product_modules)
    full = product_report_view(report)
    limited = PdfReportEngine()._pdf_product_view(report)
    full_table = next(t for t in full["sections"][0]["body"]["tables"] if t.get("role") == "native_alerts")
    limited_table = next(t for t in limited["sections"][0]["body"]["tables"] if t.get("role") == "native_alerts")
    assert len(full_table["rows"]) == 7 and full_table["record_total"] == 7
    assert len(limited_table["rows"]) == 5 and limited_table["object_total"] == 7
    assert "其余见HTML与Word" in limited_table["title"]
    assert report.product_modules == original



def test_partial_normal_results_name_the_checked_scope_and_keep_the_backup_plan():
    from vstacklens.products.customer_report import _check_result
    raw = {"check_id": "AVI-A3", "values": {}, "risk_assessment": {"limitations": ["部分分区用量未取得。"]}}
    assert _check_result(raw, "passed") == "已核对的部分未发现问题。"
    backup = {"check_id": "AVI-A7", "values": {"backup_schedule_evaluation": [
        {"description": "自动备份计划每 1 天，最近一次成功时间未取得。"}]}}
    assert _check_result(backup, "passed") == "自动备份计划每 1 天，最近一次成功时间未取得。"
