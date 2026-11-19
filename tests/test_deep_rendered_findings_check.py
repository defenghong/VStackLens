import json
import re
from datetime import timedelta

import pytest

from test_deep_report_view import real_log_analysis
from test_deep_knowledge_rules import END, HOST, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record
from vstacklens.reports.deep_inspection import render_deep_html, render_deep_pdf
from vstacklens.reports.deep_report_check import audit_deep_view, html_checks, pdf_checks
from vstacklens.reports.deep_view import build_deep_view
from vstacklens.reports.report_check import ReportCheckError
from vstacklens.reports.report_template import render_view


def test_html_audit_catches_a_missing_rendered_field_even_if_payload_contains_it():
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    html = render_view("deep", view)
    assert html_checks(view, html) == {"checked_findings": 1, "checked_rows": 1, "issues": []}
    rendered = re.sub(r'<div class="fld" data-deep-field="meaning">.*?</div>', "", html, count=1)
    [issue] = html_checks(view, rendered)["issues"]
    assert issue["format"] == "html" and issue["field"] == "含义"
    assert view["findings"][0]["title"] in issue["finding"] and view["findings"][0]["meaning"] in rendered


def test_pdf_audit_checks_compiled_pages_and_records_each_format(tmp_path):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    html = render_deep_html(view, tmp_path / "report")
    pdf = render_deep_pdf(view, html.with_suffix(".pdf"))
    audit = json.loads((html.parent / "data/report_check.json").read_text(encoding="utf-8"))
    assert audit["formats"] == {medium: {"checked_findings": 1, "checked_rows": 1, "issues": []} for medium in ("html", "pdf")}
    broken = {**view, "findings": [{**view["findings"][0], "meaning": ""}]}
    missing_pdf = render_deep_pdf(broken, tmp_path / "missing.pdf")
    [issue] = pdf_checks(view, missing_pdf)["issues"]
    assert issue["format"] == "pdf" and issue["field"] == "含义"


def test_pdf_historical_cards_are_individually_checked_even_with_the_same_title(tmp_path):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    card = {**view["findings"][0], "recovery": "", "state": "历史操作记录"}
    view["findings"] = []
    view["historical_attention"] = [card, {**card, "advice": ""}]
    pdf = render_deep_pdf(view, tmp_path / "history.pdf")
    checked = pdf_checks(view, pdf)
    assert checked["checked_findings"] == 2
    [issue] = checked["issues"]
    assert issue["finding"].startswith("历史关注 2") and issue["field"] == "建议"


def test_nfs_with_two_grades_and_history_renders_all_three_fields_in_both_formats(tmp_path):
    dataset = fixture_dataset()
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkwarning")
    rows = []
    for store, amount, days in (("连续延迟", 10, 1), ("偶发延迟", 3, 2), ("以前延迟", 3, 9)):
        for index in range(amount):
            stamp = (END - timedelta(days=days, hours=index)).isoformat()
            rows.append(f"{stamp} NFS volume {store} average I/O latency 15000(us)")
    for index, line in enumerate(sorted(rows), 1):
        stream.feed(line, index)
    dataset.records = [log_record(HOST, "vmkwarning", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture")]
    view = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)
    assert [card["level"] for card in view["findings"]] == ["P2", "P3"] and len(view["historical_attention"]) == 1

    html = render_deep_html(view, tmp_path / "package")
    render_deep_pdf(view, html.with_suffix(".pdf"))

    audit = json.loads((html.parent / "data/report_check.json").read_text(encoding="utf-8"))
    assert audit["issues"] == []
    assert audit["formats"] == {medium: {"checked_findings": 3, "checked_rows": 3, "issues": []} for medium in ("html", "pdf")}


def test_task_window_groups_same_name_and_keeps_the_actual_object_count():
    dataset = fixture_dataset()
    environment = DeepEntity(type="Environment", stable_id="fixture-center", display_ref="示例环境")
    rows = [
        {"description_id": "ResourcePool.ImportVAppLRO" if index < 2 else "VirtualMachine.clone", "entity": "示例模板" if index < 2 else "示例虚拟机",
         "entity_id": f"fixture-{index}" if index < 2 else "fixture-vm", "timestamp": (END - timedelta(hours=1, minutes=index)).isoformat()}
        for index in range(5)
    ]
    source = record(dataset, environment, "task", {"failed_count": 5}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=rows, coverage_complete=True)
    dataset.records = [source]
    [card] = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)["historical_attention"]
    templates = [obj["name"] for obj in card["objects"] if "导入虚拟机模板" in obj["name"]]
    assert templates == ["导入虚拟机模板（示例模板）"]
    [detail] = [row[1] for row in card["object_records"] if row[0] == templates[0]]
    assert "2 次（先后 2 个同名对象）" in detail
    assert "首次" in detail and "最近一次" in detail


def test_task_summary_caps_targets_and_uses_types_and_single_host_labels():
    dataset = fixture_dataset()
    environment = DeepEntity(type="Environment", stable_id="fixture-center", display_ref="示例环境")
    rows = []
    for index, (op, name, kind) in enumerate([
        ("com.vmware.ovfs.ImportSession.Create", "192.0.2.64", "HostSystem"),
        ("FileManager.deleteFile", "vSAN", "Datastore"),
        ("eam.agent.install", "vSAN", "ClusterComputeResource"),
        *(("VirtualMachine.clone", f"示例虚拟机{number}", "VirtualMachine") for number in range(4)),
    ]):
        rows.append({"description_id": op, "entity": name, "entity_type": kind, "entity_id": f"fixture-{index}",
                     "timestamp": (END - timedelta(hours=1, minutes=index)).isoformat()})
    source = record(dataset, environment, "task", {"failed_count": len(rows)}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=rows, coverage_complete=True)
    dataset.records = [source]

    [card] = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)["historical_attention"]
    labels = {row[0] for row in card["object_records"]}
    assert {"部署 OVF 模板（192.0.2.64）", "删除数据存储文件（vSAN 数据存储）", "安装集群组件（vSAN 集群）"} <= labels
    assert len(card["objects"]) == 7 and card["objectsSummary"].endswith("等 7 项")
    assert sum(label in card["objectsSummary"] for label in labels) == 6


def test_name_checks_use_actual_html_rows_and_pdf_cells(tmp_path):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    finding = view["findings"][0]
    clean = "部署 OVF 模板（192.0.2.64）"
    bad = "192.0.2.64 / 部署 OVF 模板（192.0.2.64）（同名对象2）"
    finding["object_records"] = [[clean, "失败 2 次"], ["vSAN", "承载 vSAN 流量"]]
    finding["objects"][0]["subject"] = {"name": "192.0.2.64", "host": "192.0.2.64"}
    finding["objects"].append({"name": "vSAN", "subject": {"name": "vSAN"}})
    html = render_view("deep", view)
    assert html_checks(view, html)["issues"] == []
    broken_html = html.replace(f"<td>{clean}</td>", f"<td>{bad}</td>")
    broken_view = {**view, "findings": [{**finding, "object_records": [[bad, "失败 2 次"], ["vSAN", "承载 vSAN 流量"]]}]}
    pdf = render_deep_pdf(broken_view, tmp_path / "bad.pdf")
    for medium, result in (("html", html_checks(view, broken_html)), ("pdf", pdf_checks(view, pdf))):
        assert result["checked_rows"] == 2
        assert {row["code"] for row in result["issues"]} == {"numbered_object_placeholder", "duplicate_detail_name"}
        assert all(row["row"] == 1 and row["format"] == medium and "发现 1" in row["finding"] for row in result["issues"])


def test_type_label_does_not_repeat_the_same_host_as_a_prefix():
    dataset, analysis = real_log_analysis()
    host = DeepEntity(type="HostSystem", stable_id="fixture-host", display_ref="192.0.2.64")
    other = DeepEntity(type="VirtualMachine", stable_id="fixture-vm", display_ref=host.display_ref)
    dataset.records.append(record(dataset, other, "inventory", {}))
    finding = analysis.report.findings[0]
    finding.entities = [host]
    finding.occurrences = [finding.occurrences[0].model_copy(update={"entity": host, "host": host, "object_name": host.display_ref})]
    view = build_deep_view(analysis, dataset)
    assert view["findings"][0]["object_records"][0][0] == "192.0.2.64 主机"
    assert html_checks(view, render_view("deep", view))["issues"] == []


def test_report_audit_rejects_service_accounts_in_views_and_actual_artifacts(tmp_path, monkeypatch):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    card = view["findings"][0]
    examples = [
        (r"VSPHERE.LOCAL\vpxd-extension-example", True),
        (r"VSPHERE.LOCAL\vsphere-webclient-example", True),
        ("com.vmware.vim.eam", True),
        (r"VSPHERE.LOCAL\Administrator", False),
    ]
    card["object_records"] = [[f"对象 {index}", f"由 {name} 发起"] for index, (name, _) in enumerate(examples, 1)]
    html = render_view("deep", view)
    with pytest.raises(ReportCheckError):
        render_deep_pdf(view, tmp_path / "blocked.pdf")
    monkeypatch.setattr("vstacklens.reports.report_check.strict_checks", lambda: False)
    pdf = render_deep_pdf(view, tmp_path / "service-account.pdf")
    for result in (audit_deep_view(view), html_checks(view, html)):
        issues = [issue for issue in result["issues"] if issue["code"] == "internal_service_account"]
        assert issues and {int(item["path"].rsplit("[", 1)[1][:-1]) for item in issues} == {1, 2, 3}
        assert all(not any(name in issue["text"] for name, _ in examples) for issue in issues)
    [issue] = [issue for issue in pdf_checks(view, pdf)["issues"] if issue["code"] == "internal_service_account"]
    assert "发现 1" in issue["finding"]


def test_task_actor_names_are_localized_in_customer_copy_and_retained_in_original_input():
    dataset = fixture_dataset()
    environment = DeepEntity(type="Environment", stable_id="fixture-center", display_ref="示例环境")
    names = [
        "VMware vSphere Lifecycle Manager Update Download", r"VSPHERE.LOCAL\vpxd-extension-example",
        r"VSPHERE.LOCAL\vsphere-webclient-example", "com.vmware.vim.eam", "com.vmware.vcIntegrity", r"VSPHERE.LOCAL\Administrator",
    ]
    source = record(dataset, environment, "task", {"failed_count": 6}, rule="TASK-DEEP-001")
    source.metadata.update(failed_tasks=[
        {"description_id": "HttpNfcLease.pullFromUrls" if index == 0 else "VirtualMachine.clone", "entity": "" if index == 0 else f"示例 {index}",
         "initiator_name": name, "timestamp": (END - timedelta(hours=1, minutes=index)).isoformat()}
        for index, name in enumerate(names)
    ], coverage_complete=True)
    dataset.records = [source]
    [card] = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)["historical_attention"]
    detail = "\n".join(" ".join(row) for row in card["object_records"])
    assert "下载虚拟机模板文件（未记录对象）" in detail
    assert "由生命周期管理器自动下载任务发起" in detail
    assert "虚拟机代理管理服务" in detail and "生命周期管理服务" in detail
    assert r"由 VSPHERE.LOCAL\Administrator 发起" in detail
    assert all(name not in detail for name in names[:-1])
    assert [item["initiator_name"] for item in source.metadata["failed_tasks"]] == names
