from vstacklens.deep.contracts import DeepFinding, DeepRuleDefinition


# Audited against rulepacks/builtin-vsphere-v1. These are internal identifiers.
STANDARD_RULES = {
    "SEC-DEEP-003": ["VSL-VC-005", "VSL-HOST-008"],
    "SEC-DEEP-004": ["VSL-VC-006", "VSL-HOST-023"],
    "LIFE-DEEP-002": ["VSL-CL-006"],
    "VM-DEEP-001": ["VSL-VM-001"],
    "VM-DEEP-002": ["VSL-VM-017"],
    "VM-DEEP-004": ["VSL-VM-015"],
    "VM-DEEP-005": ["VSL-VM-010", "VSL-VM-011"],
    "VM-DEEP-006": ["VSL-VM-007"],
    "CL-DEEP-001": ["VSL-HOST-003", "VSL-HOST-014"],
    "CL-DEEP-004": ["VSL-CL-001", "VSL-CL-002", "VSL-CL-009"],
    "CL-DEEP-005": ["VSL-CL-003", "VSL-CL-004", "VSL-CL-012"],
    "STO-DEEP-003": ["VSL-DS-007", "VSL-DS-008", "VSL-HOST-020"],
    "HARD-DEEP-001": ["VSL-HOST-024"],
}


def mark_rule(rule: DeepRuleDefinition) -> DeepRuleDefinition:
    identifiers = STANDARD_RULES.get(rule.rule_id, [])
    return rule.model_copy(update={"duplicates_standard": bool(identifiers), "standard_rule_ids": identifiers})


def mark_findings(findings: list[DeepFinding], rules: tuple[DeepRuleDefinition, ...]) -> dict:
    lookup = {rule.rule_id: rule for rule in rules}
    hidden = []
    for finding in findings:
        rule = lookup.get(finding.rule_id)
        identifiers = (rule.standard_rule_ids if rule else []) or STANDARD_RULES.get(finding.rule_id, [])
        if identifiers:
            finding.duplicates_standard = True
            finding.standard_rule_ids = list(identifiers)
            finding.report_visible = False
            hidden.append(finding)
    # A node requires an actual shared evidence pointer. Object/time proximity alone is insufficient.
    for chain in (finding for finding in findings if finding.rule_id == "HIST-DEEP-001"):
        pointers = {
            pointer for evidence in chain.evidence
            for pointer in [evidence.ref, evidence.raw_pointer, *evidence.derivation]
            if pointer
        }
        for node in hidden:
            if any(evidence.ref in pointers or evidence.raw_pointer in pointers for evidence in node.evidence):
                chain.related_findings.append({
                    "finding_id": node.finding_id, "title": node.title,
                    "label": "巡检报告已列", "evidence_refs": [item.ref for item in node.evidence],
                })
    return {"count": len(hidden), "rule_count": len({item.rule_id for item in hidden}),
            "label": "与标准巡检重复，保留内部证据，不在深度报告单独列出。"}
