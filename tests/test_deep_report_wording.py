from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.customer_text import customer_finding, customer_report_payload
from vstacklens.reports.report_check import inspect_text
from test_deep_knowledge_rules import CLUSTER, fixture_dataset, record


def test_storage_identifiers_do_not_suppress_other_hash_checks():
    hex_id = "a" * 32
    uuid = "12345678-1234-1234-1234-123456789abc"
    for value in (
        f"naa.{hex_id}", f"eui.{hex_id}", f"t10.{hex_id}", f"数据存储 UUID {uuid}", f"/vmfs/volumes/{uuid}/fixture",
    ):
        assert not {issue["code"] for issue in inspect_text(value)} & {"hash", "uuid"}
    assert "hash" in {issue["code"] for issue in inspect_text(f"naa.{hex_id} 其他校验码 {hex_id}")}
    assert "uuid" in {issue["code"] for issue in inspect_text(f"内部标识 {uuid}")}


def test_customer_projection_preserves_specific_impact_and_engineering_boundary():
    dataset = fixture_dataset()
    item = record(dataset, CLUSTER, "config", {"count": 0, "configured_guest_os": "Linux"}, rule="CL-DEEP-004")
    item.finding = True
    dataset.records = [item]
    result = DeepAnalyzer().analyze(dataset)
    original = next(finding for finding in result.findings if finding.rule_id == "CL-DEEP-004")
    # This check overlaps ordinary inspection, so exercise the customer
    # projection directly with its original verified evidence.
    assert original.diagnosis_boundary
    copy = customer_finding(original)
    assert not copy.impact_text and not copy.diagnosis_boundary and not copy.disconfirming_conditions
    assert "count" not in copy.evidence[0].value_summary["value"]
    assert original.evidence[0].value_summary["value"]["count"] == 0
    assert "Linux" in copy.evidence[0].value_summary["value"]["configured_guest_os"]
    original.impact_text = "已确认该对象的备用链路不可用。"
    assert customer_finding(original).impact_text == original.impact_text
    assert any(row["action"] == "analysis.finding_boundaries" for row in result.diagnostic.collection_log)


def test_replay_keeps_internal_boundary_contract_and_strips_it_from_customer_payload():
    dataset = fixture_dataset()
    result = DeepAnalyzer().analyze(dataset)
    assert "不替代历史原始结论" in result.report.boundary_statement
    payload = customer_report_payload(result.report, dataset.dataset_id)["report"]
    assert payload["boundary_statement"] == ""
    assert "boundary" not in payload["analysis_provenance"]
    assert result.diagnostic.analysis_provenance["boundary"] == result.report.boundary_statement
