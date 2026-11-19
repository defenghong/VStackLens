"""Portable checks for the saved standard report content revised in SR-02–07."""
from copy import deepcopy
from datetime import UTC, datetime

import pytest

from test_customer_report_caliber import row as captured_result
from test_license_assignment_final import assignment, content, license
from vstacklens.collection.license_state import fields, query_entity_license
from vstacklens.reports.document_model import get_document
from vstacklens.reports.document_output import document_for_medium
from vstacklens.reports.document_pdf import pdf_payload
from vstacklens.reports.report_model import (
    CustomerInfo, EnvironmentSummary, HealthScore, ReportData, ReportInfo, RiskSummary,
)


CAPTURED = datetime(2026, 11, 12, 3, tzinfo=UTC)


def result(rule, kind, key, status, *, level="P3", detail=None, **values):
    saved = captured_result(rule, kind, key, level, result_status=status,
                            observed_detail=detail or {}, **values)
    if status != "failed":
        saved["risk_level"] = None
    return saved


def asset(kind, key, **properties):
    return {"object_type": kind, "object_key": key, "object_name": key, "properties": properties}


def report(assets, results):
    return ReportData(
        report_info=ReportInfo(report_id="content-synthetic", run_id="content-synthetic",
                               generated_at=CAPTURED.isoformat(), report_title="合成标准巡检报告"),
        customer_info=CustomerInfo(customer_name="合成测试", site_name="测试站点", vcenter="合成管理中心"),
        environment_summary=EnvironmentSummary(scope_statement="纯合成报告内容回归", checked_object_total=sum(map(len, assets.values()))),
        health_score=HealthScore(score=100, grade="A", explanation="合成测试"),
        risk_summary=RiskSummary(),
        asset_inventory={"details": assets},
        caliber_inputs={"object_results": results, "findings": [], "rule_checklist": []},
    )


def environment_table(document, identifier):
    return next(block for section in document["sections"] if section["kind"] == "environment"
                for group in section["groups"] for block in group["blocks"] if block["id"] == identifier)


def problem(document, identifier):
    return next(item for section in document["sections"] if section["kind"] == "problems"
                for item in section["items"] if item["id"] == identifier)


def license_properties(key, *, host, denied=False):
    kind = "HostSystem" if host else "vCenter"
    product = "VMware ESX Server" if host else "VMware VirtualCenter Server"
    info = license(... if host else "Never", product=product)
    entries = [assignment(info, key)]
    source = content(entries, failure=PermissionError() if denied else None)
    state = query_entity_license(source, key, kind, "vc-A", now=CAPTURED)
    return fields(state, host=host)


def test_six_license_objects_are_present_in_every_format_and_missing_expiry_is_explained():
    vc = asset("vCenter", "vc-A", **license_properties("vc-A", host=False))
    hosts = [asset("HostSystem", f"主机{i}", **license_properties(f"主机{i}", host=True)) for i in range(5)]
    saved = [result("VSL-VC-006", "vCenter", "vc-A", "passed")]
    saved += [result("VSL-HOST-023", "HostSystem", host["object_key"], "unavailable") for host in hosts]
    source = report({"vCenter": [vc], "HostSystem": hosts}, saved)
    original = deepcopy((source.asset_inventory, source.caliber_inputs))
    document = get_document(source, {})
    expected_names = {"vc-A", *(host["object_name"] for host in hosts)}

    for output in (pdf_payload(document), document_for_medium(document, "html"), document_for_medium(document, "word")):
        table = environment_table(output, "license-expiry-details")
        assert {entry["name"] for entry in table["rows"]} == expected_names
        assert table["total"] == 6 and not table.get("omit_pdf")
        assert all(block["id"] != "license-expiry-summary" for section in output["sections"] if section["kind"] == "environment"
                   for group in section["groups"] for block in group["blocks"])
        assert next(entry["cells"] for entry in table["rows"] if entry["name"] == "vc-A") == ["vc-A", "永久授权", "不限期", "正常"]
        assert all(entry["cells"][1:] == ["—", "—", "资料不足"] for entry in table["rows"] if entry["name"] != "vc-A")
        assert len(table["notes"]) == 1
        assert "主机许可信息里没有返回到期时间" in table["notes"][0]
        assert "在 vCenter 许可管理中核对到期日" in table["notes"][0]
    assert (source.asset_inventory, source.caliber_inputs) == original


def test_large_license_table_keeps_complete_objects_and_explicitly_explains_pdf_summary():
    vc = asset("vCenter", "vc-A", **license_properties("vc-A", host=False))
    hosts = [asset("HostSystem", f"主机{i}", **license_properties(f"主机{i}", host=True)) for i in range(10)]
    saved = [result("VSL-VC-006", "vCenter", "vc-A", "passed")]
    saved += [result("VSL-HOST-023", "HostSystem", host["object_key"], "unavailable") for host in hosts]
    source = report({"vCenter": [vc], "HostSystem": hosts}, saved)
    original = deepcopy((source.asset_inventory, source.caliber_inputs))
    document = get_document(source, {})
    expected_names = {"vc-A", *(host["object_name"] for host in hosts)}

    for output in (document, document_for_medium(document, "html"), document_for_medium(document, "word")):
        complete = environment_table(output, "license-expiry-details")
        assert {entry["name"] for entry in complete["rows"]} == expected_names
        assert complete["total"] == 11 and not complete.get("pdf_only")

    pdf_document = pdf_payload(document)
    pdf_blocks = [block for section in pdf_document["sections"] if section["kind"] == "environment"
                  for group in section["groups"] for block in group["blocks"]]
    assert all(block["id"] != "license-expiry-details" for block in pdf_blocks)
    summary = next(block for block in pdf_blocks if block["id"] == "license-expiry-summary")
    assert summary["pdf_only"]
    assert {tuple(entry["cells"]) for entry in summary["rows"]} == {
        ("10 台 ESXi 主机", "资料不足"), ("1 个 vCenter", "正常"),
    }
    omission = summary["notes"][0]
    assert "共 11 个对象" in omission
    assert "已省略逐对象名称、到期日期和剩余天数" in omission
    assert "Word / HTML" in omission and "授权到期核验" in omission
    assert environment_table(document, "license-expiry-details")["total"] == 11
    assert (source.asset_inventory, source.caliber_inputs) == original


def test_missing_license_permission_keeps_its_own_cause():
    props = license_properties("权限不足的主机", host=True, denied=True)
    source = report({"HostSystem": [asset("HostSystem", "权限不足的主机", **props)]}, [
        result("VSL-HOST-023", "HostSystem", "权限不足的主机", "unavailable"),
    ])
    table = environment_table(get_document(source, {}), "license-expiry-details")
    displayed = dict(zip(table["headers"], table["rows"][0]["cells"], strict=True))
    assert displayed["对象"] == "权限不足的主机" and displayed["状态"] == "资料不足"
    assert displayed.get("到期日期", "—") == displayed.get("剩余天数", "—") == "—"
    assert "权限" in "".join(table["notes"])
    assert "没有返回到期时间" not in "".join(table["notes"])


def test_unknown_shutdown_duration_is_visible_and_zero_days_are_kept():
    machines = [asset("VirtualMachine", "未记录时间的虚拟机", power_state="poweredOff", powered_off_days=None),
                asset("VirtualMachine", "刚关机的虚拟机", power_state="poweredOff", powered_off_days=0)]
    saved = [result("VSL-VM-018", "VirtualMachine", vm["object_key"], "failed", current_value=True) for vm in machines]
    source = report({"VirtualMachine": machines}, saved)
    document = get_document(source, {})
    node = problem(document, "VM-LONG-POWERED-OFF")
    rows = {entry["name"]: entry["cells"] for entry in node["representative_table"]["rows"]}
    column = node["representative_table"]["headers"].index("关机时长")
    assert rows["未记录时间的虚拟机"][column] == "未记录关机时间"
    assert rows["刚关机的虚拟机"][column] == "0 天"
    appendix = next(table for table in document["appendices"] if table["id"] == "problem-VM-LONG-POWERED-OFF")
    assert {entry["name"]: entry["cells"] for entry in appendix["rows"]} == rows


def test_lifecycle_explains_version_group_count_without_changing_saved_verdicts():
    saved = []
    groups = (("7.0", ["主机甲", "主机乙"], "P2"), ("8.0", ["主机丙", "主机丁", "主机戊"], "P3"))
    for version, names, level in groups:
        detail = {"lifecycle_version": version, "lifecycle_host_count": len(names), "lifecycle_host_names": names}
        saved.append(result("VSL-HOST-027", "HostSystem", f"esxi-lifecycle:{version}", "failed", level=level,
                            object_name=f"ESXi {version}（{len(names)} 台主机）", current_value=version,
                            detail=detail, evidence_summary_zh=f"版本 {version} 支持期限需要关注。"))
    source = report({}, saved)
    before = deepcopy(source.caliber_inputs)
    document = get_document(source, {})
    node = problem(document, "HOST-LIFECYCLE")
    assert node["objects"] == 5 and node["unit"] == "台主机"
    assert "5 台 ESXi 主机" in node["current"]
    table = node["representative_table"]
    assert table["headers"] == ["主机", "成员主机", "等级与支持状态"]
    assert {entry["level"] for entry in table["rows"]} == {"P2", "P3"}
    expected={name:level for _,names,level in groups for name in names}
    assert {entry["name"]:entry["level"] for entry in table["rows"]} == expected
    for entry in table["rows"]:
        assert entry["cells"][1] == entry["name"]
        assert entry["cells"][2].startswith(entry["level"])
    assert source.caliber_inputs == before
    assert [(r["result_status"], r["risk_level"]) for r in source.caliber_inputs["object_results"]] == [("failed", "P2"), ("failed", "P3")]


@pytest.mark.parametrize("ntp_status,caption", [("passed", "符合基线"), ("unavailable", "资料不足"), ("not_applicable", "不适用")])
def test_security_matrix_describes_saved_compliance_instead_of_service_running_state(ntp_status, caption):
    host = asset("HostSystem", "主机甲", ssh_running=True, esxi_shell_running=False)
    healthy = asset("HostSystem", "主机乙", ssh_running=False, esxi_shell_running=False)
    saved = [result("VSL-HOST-002", "HostSystem", "主机甲", "failed", current_value=True),
             result("VSL-HOST-016", "HostSystem", "主机甲", "passed", current_value=False),
             result("VSL-HOST-003", "HostSystem", "主机甲", ntp_status, current_value=1)]
    saved += [result(rule, "HostSystem", "主机乙", "passed") for rule in ("VSL-HOST-002", "VSL-HOST-016", "VSL-HOST-003")]
    source = report({"HostSystem": [host, healthy]}, saved)
    document = get_document(source, {})
    appendix = next(table for table in document["appendices"] if table["id"] == "security")
    rows = {entry["name"]: entry["cells"] for entry in appendix["rows"]}
    assert rows["主机甲"] == ["主机甲", "不符合基线", "符合基线", caption]
    assert rows["主机乙"] == ["主机乙", "符合基线", "符合基线", "符合基线"]
    for output in (pdf_payload(document), document_for_medium(document, "html"), document_for_medium(document, "word")):
        table = environment_table(output, "security-attention")
        assert table["rows"][0]["cells"][1] == "不符合基线"
    assert source.asset_inventory["details"]["HostSystem"][0]["properties"]["ssh_running"] is True
