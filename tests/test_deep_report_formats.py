from copy import deepcopy
from datetime import datetime
import json

import pymupdf
import pytest

from vstacklens.application.report_names import report_name
from vstacklens.cli import build_parser
from vstacklens.deep.report import DeepWordReportBuilder
from vstacklens.deep.service import DeepInspectionService
from vstacklens.reports.deep_inspection import render_deep_html, render_deep_pdf


def healthy_deep_view():
    return {'meta': {'title': report_name('离线客户', '离线环境', kind='deep', now=datetime(2026, 11, 5, 13, 10)),
                    'customer': '离线客户', 'envName': '离线环境', 'inspectedAt': '2026-11-05 13:10',
                    'target': '示例环境', 'scopeText': '示例资料已完成三项检查。', 'banner': '示例资料，仅供格式测试',
                    'windowStart': '2026-10-06', 'windowEnd': '2026-11-05', 'windowDays': 30},
            'summary': {'conclusion': '示例资料未发现需要处理的问题。', 'affectedDetail': '三项示例检查均已完成。',
                        'affectedDisplay': '未确认', 'affectedUnit': '', 'maintenance': {'value': '不需要', 'detail': '示例检查无需变更。'},
                        'data_state': 'complete', 'limitations': []},
            'standard_findings_count': 0, 'findings': [], 'chains': [], 'timeline': {'events': []},
            'environment': {'kpis': [], 'tables': [], 'sources': [{'name': '示例资料', 'status': 'ok', 'text': '已完成三项检查'}]},
            'statistics': {'handle': 0, 'trend': 0, 'levels': {'P1': 0, 'P2': 0, 'P3': 0}}}


def test_d01_deep_customer_outputs_are_html_and_pdf_from_the_same_view(tmp_path):
    view = healthy_deep_view()
    original = deepcopy(view)
    html = render_deep_html(view, tmp_path / 'package')
    pdf = render_deep_pdf(view, html.parent / (view['meta']['title'] + '.pdf'))
    with pymupdf.open(stream=pdf.read_bytes(), filetype='pdf') as document:
        text = ''.join(page.get_text() for page in document)
        assert document.metadata['title'] == view['meta']['title']
        assert '示例资料未发现需要处理的问题' in text and '三项检查' in text
        assert '复核指引' not in text and '时间线' not in text and '发现详情' not in text
    assert not list(html.parent.rglob('*.docx')) and view == original
    audit = json.loads((html.parent / 'data/report_check.json').read_text('utf-8'))
    assert audit['issues'] == [] and audit['html_counts'] == audit['pdf_counts']


def test_deep_word_request_is_rejected_before_reading_a_workbook_or_writing_history(tmp_path, monkeypatch):
    existing = tmp_path / 'historical.docx'
    existing.write_bytes(b'previous delivery must remain')
    monkeypatch.setattr('vstacklens.deep.service.load_vcenter_connection_from_workbook',
                        lambda *a, **k: pytest.fail('must reject format before reading credentials'))
    with pytest.raises(ValueError, match='不再生成 Word'):
        DeepInspectionService().collect_and_analyze_vcenter(tmp_path / 'private.xlsx', tmp_path / 'new', docx_out=existing)
    with pytest.raises(ValueError, match='不再生成 Word'):
        DeepWordReportBuilder().render(None, existing, None)
    assert existing.read_bytes() == b'previous delivery must remain'
    assert not list(tmp_path.rglob('*.db')) and not (tmp_path / 'new').exists()


def test_deep_cli_no_longer_offers_a_word_option():
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(['run-deep-dataset', '--dataset', 'offline.json', '--docx-out', 'old.docx'])
    args = parser.parse_args(['run-deep-dataset', '--dataset', 'offline.json'])
    assert not hasattr(args, 'docx_out')


def test_no_data_is_not_a_zero_risk_client_pdf(tmp_path):
    view = healthy_deep_view()
    view['summary']['data_state'] = 'unavailable'
    view['summary']['conclusion'] = '资料不足，本次无法形成可信结论。'
    html = render_deep_html(view, tmp_path / 'diagnosis')
    with pytest.raises(ValueError, match='资料不足'):
        render_deep_pdf(view, html.parent / 'empty.pdf')
    assert html.is_file() and not (html.parent / 'empty.pdf').exists()
