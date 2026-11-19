from datetime import timedelta

from test_deep_knowledge_rules import END, HOST, fixture_dataset
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.historical_analysis import event_observations
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record


def test_ungraded_kb_match_owns_command_context_but_not_another_command():
    dataset = fixture_dataset()
    stream = LogStream(knowledge=load_knowledge_pack(), category="vmkernel")
    start = END - timedelta(hours=1)
    context_time = start + timedelta(milliseconds=6)
    primary = "hwrm_send_msg:441: [vmnic4 : 0xabc] HWRM cmd error, cmd_type 0x90(HWRM_CFA_L2_FILTER_ALLOC) error 0x2 seq 5092"
    messages = [
        (start, primary),
        (context_time, "hwrm_snd_fw_msg:598: [vmnic4 : 0xabc] cmd:00000090"),
        (context_time + timedelta(milliseconds=1), "uplink_apply_filter:1312: [vmnic4 : 0xabc] failed to apply the filter"),
        (start + timedelta(milliseconds=10), primary.replace("5092", "5094")),
        (context_time + timedelta(milliseconds=10), "hwrm_snd_fw_msg:598: [vmnic4 : 0xabc] cmd:00000090"),
        (context_time + timedelta(milliseconds=10), "uplink_apply_filter:1312: [vmnic4 : 0xabc] failed to apply the filter"),
        (start + timedelta(seconds=1), "hwrm_send_msg:441: [vmnic4 : 0xabc] HWRM cmd error HWRM_CFA_L2_FILTER_ALLOC seq 5093"),
    ]
    for index, (stamp, message) in enumerate(messages, 1):
        stream.feed(f"{stamp.isoformat()} cpu31:29)WARNING: bnxtnet: {message}", index)
    dataset.records = [log_record(HOST, "vmkernel", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture")]
    result = DeepAnalyzer().analyze(dataset)
    [item] = [finding for finding in result.report.historical_attention if finding.rule_id in {"NET-LOG-001", "knowledge.net-002"}]
    assert item.rule_id == "NET-LOG-001"
    assert item.display_priority is None
    assert item.evidence[0].value_summary["value"]["line_count"] == 1
    overlap = next(entry for entry in result.diagnostic.collection_log if entry["action"] == "analysis.legacy_log_overlap")
    assert overlap["rules"]["NET-LOG-001"]["matched_rows"] == 2
    assert overlap["rules"]["NET-LOG-001"]["companion_rows"] == 4


def test_event_overlap_only_suppresses_the_named_legacy_rule():
    sample = {
        "timestamp": (END - timedelta(hours=1)).isoformat(), "event_type": "esx.problem.vmfs.heartbeat.timedout",
        "message": "vMotion migration failed", "resolved_entities": [HOST.model_dump()],
    }
    rows = event_observations([sample], {"STO-DEEP-002": {id(sample)}})
    assert rows and all("STO-DEEP-002" not in row["rule_ids"] for row in rows)
    assert any("COMPUTE-DEEP-001" in row["rule_ids"] for row in rows)
