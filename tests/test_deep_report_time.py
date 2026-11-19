from copy import deepcopy

from test_deep_report_view import real_log_analysis
from vstacklens.reports.deep_view import build_deep_view, local_time, text
from vstacklens.reports.report_check import audit_view, inspect_text


def test_d05_utc_and_offset_times_display_in_beijing_without_borrowing_the_system_timezone():
    assert local_time('2026-11-05T05:10:41Z') == local_time('2026-11-05T13:10:41+08:00') == '2026-11-05 13:10'
    assert local_time('2026-11-05T05:10:41Z', short=True) == '11-05 13:10'
    assert local_time('2026-11-05 05:10:41') == '资料不足'
    assert text('记录于2026年11月05日 13:10:41（北京时间）') == '记录于2026-11-05 13:10'


def test_original_log_times_have_adjacent_local_times_and_remain_subject_to_identifier_checks():
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    blocks = view['findings'][0]['evidence'][0]['blocks']
    logs = [block for block in blocks if block['kind'] == 'log']
    assert logs and all('2026-' in block['lines'][0]['ts'] and '北京时间' in block['lines'][0]['ts']
                        and 'T' in block['lines'][0]['msg'] for block in logs)
    assert logs[0]['lines'][0]['msg'] == analysis.report.findings[0].evidence[0].value_summary['raw_log_evidence'][0]['line']
    assert audit_view(view)['issues'] == []
    assert inspect_text('STO-LOG-001', technical=True)[0]['code'] == 'rule_id'


def test_numbering_and_references_follow_final_priority_sorting():
    dataset, analysis = real_log_analysis()
    original = analysis.report.findings[0]
    first = original.model_copy(update={'finding_id': 'source-first', 'display_priority': 'P2', 'fact': '结合 source-second 的证据复核。'})
    second = original.model_copy(update={'finding_id': 'source-second', 'display_priority': 'P1'})
    analysis.report.findings = [first, second]
    snapshot = analysis.report.model_dump()
    view = build_deep_view(analysis, dataset)
    assert [finding['source_id'] for finding in view['findings']] == ['source-second', 'source-first']
    assert [finding['no'] for finding in view['findings']] == [1, 2]
    assert view['findings'][1]['symptom'] == '结合发现 1 的证据复核。'
    assert analysis.report.model_dump() == snapshot
