from pathlib import Path
from datetime import timedelta

from test_deep_knowledge_rules import END, HOST, fixture_dataset
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import DeepDataset, DeepEntity, DeepFinding, FindingScope
from vstacklens.deep.customer_text import ENGLISH_SENTENCE, ISO_TIME, RULE_ID, chinese_text, customer_prose, localize_findings
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record
from vstacklens.reports.deep_view import build_deep_view


CUSTOMER_FIELDS = ("title", "fact", "finding", "verification_guidance", "diagnosis_boundary", "impact_text", "urgency_text")


def check_customer_fields(finding):
    for text in [*(getattr(finding, name) for name in CUSTOMER_FIELDS), *finding.disconfirming_conditions]:
        assert not ENGLISH_SENTENCE.search(text), text
        assert not ISO_TIME.search(text), text
        assert not RULE_ID.search(text), text
        assert not any(token in text for token in ("guesttoolsnotrunning", "poweredOff", "legacy", "INSUFFICIENT_DATA"))
    if finding.display_priority == "P4":
        assert not finding.report_visible and not finding.impact_text and not finding.urgency_text
    else:
        assert finding.display_priority in {"P1", "P2", "P3"}
        assert finding.impact_text and finding.urgency_text


def test_all_rule_customer_fields_are_chinese_and_have_no_raw_ids_or_enums():
    for rule in BUILTIN_DEEP_RULES:
        finding = DeepFinding(
            finding_id="synthetic", rule_id=rule.rule_id, rule_version=rule.rule_version,
            category=rule.category, confidence_class=rule.confidence_class,
            scope=FindingScope(scope_type="entity", scope_id="synthetic", dimension_key="test"),
            entities=[DeepEntity(type="HostSystem", stable_id="synthetic")],
            title=rule.title, fact="Vendor evidence requires a manual check at 2026-11-05T01:02:03Z",
            finding=f"{rule.rule_id} poweredOff 2026-11-05T01:02:03Z",
            verification_guidance=rule.verification_guidance, diagnosis_boundary=rule.diagnosis_boundary,
            disconfirming_conditions=rule.disconfirming_conditions, display_priority=rule.display_priority,
        )
        localize_findings([finding])
        check_customer_fields(finding)


def test_real_analysis_pipeline_keeps_numeric_facts_and_differentiates_priorities():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    result = DeepAnalyzer().analyze(dataset)
    for finding in result.findings:
        check_customer_fields(finding)
    snapshot = next(item for item in result.findings if item.rule_id == "VM-DEEP-001")
    apd = next(item for item in result.findings if item.rule_id == "STO-DEEP-001")
    assert "天" in snapshot.fact
    assert apd.display_priority == "P1" and apd.impact == "high" and apd.urgency == "prompt"
    assert "不能由历史记录确认当前仍存在" in apd.fact
    public = next(item for item in result.report.findings if item.rule_id == "STO-DEEP-001")
    assert "不能由历史记录" not in public.fact and "最近一次记录在最近 7 天内" in public.fact
    assert snapshot.impact != apd.impact
    template = next(item for item in dataset.records if item.metadata.get("rule_id") == "VM-DEEP-001")
    limited = [template.model_copy(deep=True), template.model_copy(deep=True)]
    for index, record in enumerate(limited):
        record.record_id = f"synthetic-limit-{index}"
        record.entity.stable_id = f"synthetic-vm-{index}"
        record.metadata["rule_id"] = "VM-DEEP-005"
        record.value = {"cpu_limit_mhz": None if index == 0 else 7200,
                        "memory_limit_mb": 1024 if index == 0 else None}
    dataset.records = limited
    from vstacklens.deep.customer_text import customer_finding
    from vstacklens.deep.finding_groups import customer_groups

    findings = [item for item in DeepAnalyzer().analyze(dataset).findings if item.rule_id == "VM-DEEP-005"]
    [grouped] = customer_groups(findings)
    finding = customer_finding(grouped)
    assert "7200 MHz" in finding.fact and "1024 MB" in finding.fact


def test_enum_and_timestamp_rendering_is_explicit_beijing_time():
    text = chinese_text("客户机 poweredOff，支持级别 legacy，记录于 2026-11-05T01:02:03Z，VM-DEEP-007。")
    assert "已关机" in text and "旧版支持级别" in text
    assert "09:02:03（北京时间）" in text
    assert "VM-DEEP-007" not in text
    assert chinese_text("used 高于 total") == "已用量高于总容量"
    assert chinese_text("在 vCenter Alarm 事件中核对 Teaming/LACP") == "在 vCenter 告警事件中核对网卡绑定与链路聚合"
    assert customer_prose("延迟 22,966.651 毫秒 ， 使用率 91.245 % 。") == "延迟 22,966.7 毫秒，使用率 91.2%。"


def test_customer_symptom_reports_real_occurrences_beijing_times_and_latency_units():
    dataset = fixture_dataset()
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkwarning")
    for index, latency in enumerate((52_200, 213_573, 61_200)):
        when = (END - timedelta(hours=3 - index)).isoformat()
        line = f"{when} NFS volume 示例存储 performance has deteriorated. I/O latency increased from average value of 0(us) to {latency}(us)"
        stream.feed(line, index + 10)
    dataset.records = [log_record(HOST, "vmkwarning", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture")]
    result = DeepAnalyzer().analyze(dataset)
    [finding] = build_deep_view(result, dataset)["findings"]
    symptom = finding["symptom"]
    assert "NFS 存储延迟恶化」3 次" in symptom and "最高 213.6 毫秒" in symptom
    assert "首次" in symptom and "最近一次" in symptom and "（北京时间）" in symptom
    assert symptom.endswith("最近一次记录在最近 7 天内。")
    assert "3 次" in finding["object_records"][0][1] and "213.6 毫秒" in finding["object_records"][0][1]


def test_hyphenated_device_identifier_does_not_erase_real_latency_numbers():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    result = DeepAnalyzer().analyze(dataset)
    finding = result.findings[0].model_copy(deep=True)
    finding.rule_id = "STO-LOG-001"
    finding.evidence = []
    finding.fact = "已取得日志中，存储或设备 Synology-NAS-host 出现 51 次延迟恶化，最高 138.168 毫秒。"
    finding.finding = finding.fact
    localize_findings([finding])
    assert "51 次" in finding.fact and "138.168 毫秒" in finding.fact
    assert "Synology-NAS-host" in finding.fact
    check_customer_fields(finding)
