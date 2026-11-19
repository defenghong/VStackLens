from pathlib import Path

import yaml

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import DeepDataset
from vstacklens.deep.standard_overlap import STANDARD_RULES, mark_findings


def test_standard_identifiers_are_real_and_rules_carry_explicit_markers():
    root = Path(__file__).parents[1]
    actual = {
        item["rule_id"]
        for path in (root / "rulepacks/builtin-vsphere-v1/rules").glob("*.yaml")
        for item in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
    }
    for rule in BUILTIN_DEEP_RULES:
        if rule.rule_id in STANDARD_RULES:
            assert rule.duplicates_standard
            assert rule.standard_rule_ids
            assert set(rule.standard_rule_ids) <= actual


def test_overlap_stays_internal_and_tools_never_creates_a_finding():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    snapshot = next(item for item in dataset.records if item.metadata.get("rule_id") == "VM-DEEP-001")
    tools = snapshot.model_copy(deep=True)
    tools.record_id = "tools-evidence"
    tools.metadata["rule_id"] = "VM-DEEP-003"
    dataset.records.append(tools)
    result = DeepAnalyzer().analyze(dataset)
    hidden = [item for item in result.findings if item.duplicates_standard]
    assert hidden
    assert all(not item.report_visible and item.standard_rule_ids for item in hidden)
    assert all(not item.duplicates_standard for item in result.report.findings)
    assert result.report.standard_duplicate_summary["count"] == len(hidden)
    assert not any(item.rule_id == "VM-DEEP-003" for item in result.findings)
    assert next(item for item in result.rule_results if item.rule_id == "VM-DEEP-003").status == "NOT_EVALUATED"
    assert dataset.records[-1].record_id == "tools-evidence"


def test_chain_can_refer_to_hidden_node_only_when_its_proof_is_in_chain():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    result = DeepAnalyzer().analyze(dataset)
    node = next(item for item in result.findings if item.rule_id == "VM-DEEP-001")
    chain = node.model_copy(deep=True)
    chain.rule_id, chain.finding_id = "HIST-DEEP-001", "chain"
    chain.related_findings = []
    mark_findings([node, chain], BUILTIN_DEEP_RULES)
    assert chain.related_findings[0]["label"] == "巡检报告已列"
    unrelated = chain.model_copy(deep=True)
    unrelated.evidence = []
    unrelated.related_findings = []
    mark_findings([node, unrelated], BUILTIN_DEEP_RULES)
    assert not unrelated.related_findings
