from copy import deepcopy

import pymupdf

from test_deep_completeness import log_record, sample_dataset
from test_deep_report_view import real_log_analysis
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepReport
from vstacklens.deep.log_periods import COMPLETE
from vstacklens.reports.deep_inspection import render_deep_html, render_deep_pdf
from vstacklens.reports.deep_log_periods import clock_text, duration_text, log_period_view
from vstacklens.reports.deep_view import build_deep_view


def test_complete_short_current_log_remains_normal_and_preserves_rotation_and_forwarding():
    dataset = sample_dataset()
    dataset.records = [log_record(dataset, 'vmkernel', ['2026-11-05T00:00:00Z INFO ordinary'],
                                 read_complete=True, pagination_complete=True, log_status='ok',
                                 scanned_line_count=1, total_line_count=1, source_route='direct',
                                 logger_rotation={'vmkernel': {'size_kib': 10240, 'rotate_count': 8}},
                                 remote_log_servers=['udp://192.0.2.120:514'])]
    result = DeepAnalyzer().analyze(dataset)
    original = result.report.model_dump()
    view = build_deep_view(result, dataset)
    logs = view['log_collection']
    row = next(row for row in logs['rows'] if row['category'] == 'vmkernel')
    supplied = next(row for row in result.report.log_collection_periods if row['category'] == 'vmkernel')
    assert row['complete'] and COMPLETE in row['note']
    assert row['note'] == supplied['reason']
    assert '192.0.2.120' in row['note'] and '10MiB' in row['note'] and row['duration'] == '0 秒'
    assert '直连 1 台，经 vCenter 0 台' in logs['summary'] and '覆盖最短' in logs['summary']
    assert '14天' not in str(logs) and '14 天' not in str(logs)
    assert all(row['category'] not in {'vpxd', 'vsan'} for row in logs['rows'])
    assert not any(source.get('category') == 'vmkernel' for source in view['environment']['sources'])
    assert result.report.model_dump() == original


def test_period_summary_counts_sources_without_double_counting_fallback_and_keeps_all_rows():
    report = DeepReport(log_collection_periods=[
        {'object': f'示例主机{index}', 'category': 'hostd', 'source': '中途回退' if index == 7 else '直连',
         'read_complete': index != 7, 'actual_start': '2026年11月05日 08:00:00（北京时间）',
         'actual_end': '2026年11月05日 08:00:05（北京时间）', 'duration_seconds': index,
         'reason': '当前文件已读完' if index != 7 else '用户停止，保留已取得部分'} for index in range(8)],
        log_collection_summary={'actual_start': '2026年11月05日 08:00:00（北京时间）',
            'actual_end': '2026年11月05日 08:00:05（北京时间）',
            'shortest': {'object': '示例主机0', 'category': 'hostd', 'duration_seconds': 0},
            'direct_host_count': 7, 'vcenter_host_count': 1, 'midstream_fallback_host_count': 1,
            'fallback_reason_counts': {'直连读取中断': 1}})
    before = deepcopy(report.model_dump())
    view = log_period_view(report)
    assert len(view['rows']) == 8 and view['preview_count'] == 6 and view['missing_count'] == 1
    assert '直连 7 台，经 vCenter 1 台' in view['summary'] and '中途回退 1 台' in view['summary']
    assert '直连读取中断' in view['summary']
    assert next(row for row in view['rows'] if row['host'] == '示例主机7')['note'].startswith('资料不足：')
    assert report.model_dump() == before
    assert duration_text(None) == '资料不足' and duration_text(0) == '0 秒'
    assert duration_text(545.159) == '9 分 5 秒' and duration_text(59.8) == '1 分'
    assert clock_text('2026-11-05T00:00:00Z') == '2026-11-05 08:00:00'
    assert clock_text('2026-11-05T00:00:00') == '资料不足'
    empty = log_period_view(DeepReport(log_collection_summary={'direct_host_count': 0, 'vcenter_host_count': 0}))
    assert empty['summary'] == '日志周期资料不足。' and empty['rows'] == []


def test_pdf_contains_only_period_summary_and_html_preserves_full_log_details(tmp_path):
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    old_counts = deepcopy(view['statistics'])
    html = render_deep_html(view, tmp_path / 'periods')
    pdf = render_deep_pdf(view, html.parent / (html.stem + '.pdf'))
    with pymupdf.open(pdf) as document:
        actual = ''.join(''.join(page.get_text().split()) for page in document)
    assert ''.join(view['log_collection']['summary'].split()) in actual
    assert '实际时间范围（北京时间）' not in actual and '展开其余' not in actual
    assert '本次日志采集周期' in html.read_text('utf-8')
    assert view['statistics'] == old_counts
