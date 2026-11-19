"""Partial collection never becomes a successful trend point."""
from contextlib import closing
from types import SimpleNamespace

import pytest

from test_standard_progress_completion import synthetic_run
from vstacklens.application.collection_quality import assess_collection_quality
from vstacklens.db.connection import connect


@pytest.mark.parametrize('total,failed,partial', [(10, 1, False), (10, 2, True), (0, 0, False)])
def test_threshold_is_strictly_over_ten_percent(total, failed, partial):
    rows = [{'object_type': 'HostSystem', 'properties': {'collection_status': 'failed' if i < failed else 'collected'}}
            for i in range(total)]
    result = assess_collection_quality({'objects': rows, 'collection_warnings': []})
    assert (result['state'] == 'partial') is partial
    if partial:
        assert f'{failed}/{total}' in result['reason'] and '具体原因未记录' in result['reason']


def test_warning_does_not_invent_a_failed_stage_but_explicit_stage_does():
    raw = {'objects': [], 'collection_warnings': [{'context': 'optional', 'status': 'error'}]}
    assert assess_collection_quality(raw)['state'] == 'complete'
    raw['collection_stages'] = [{'stage': '存储', 'status': 'failed', 'reason_code': 'permission_denied'}]
    quality = assess_collection_quality(raw)
    assert quality['state'] == 'partial' and '存储阶段' in quality['reason'] and '读取权限不足' in quality['reason']


def test_collector_cancelled_result_never_becomes_success(synthetic_run, monkeypatch):
    from vstacklens.application.inspection_runner import RunnerCancelledError
    state = synthetic_run
    monkeypatch.setattr(state.runner, '_collect_with_progress', lambda *args: {
        'objects': [{'object_type': 'vCenter', 'object_key': 'vc', 'object_name': 'vc', 'properties': {}}],
        'collection_status': 'cancelled',
    })
    identities = []
    state.request.identity_validator = identities.append
    with pytest.raises(RunnerCancelledError):
        state.runner.run_vcenter(state.request)
    assert identities == []
    with closing(connect(state.request.db_path)) as conn:
        assert conn.execute('SELECT run_status FROM inspection_runs').fetchone()[0] == 'cancelled'


def test_partial_run_is_persisted_and_excluded_from_history(synthetic_run, monkeypatch):
    state = synthetic_run
    objects = [{'object_type': 'vCenter', 'object_key': 'vc', 'object_name': 'vc', 'properties': {'connected': True}}]
    objects += [{'object_type': 'HostSystem', 'object_key': f'host-{i}', 'object_name': f'host-{i}',
                 'properties': {'collection_status': 'failed' if i < 2 else 'collected'}} for i in range(10)]
    monkeypatch.setattr(state.runner, '_collect_with_progress', lambda *args: {'objects': objects})
    result = state.runner.run_vcenter(state.request, lambda stage, percent: state.events.append((stage, percent)))
    assert result.partial and '主机 2/10' in result.partial_reason
    assert state.events[-1] == ('partial', 100)
    with closing(connect(state.request.db_path)) as conn:
        row = conn.execute('SELECT run_status, current_stage, error_message FROM inspection_runs WHERE run_id=?', (result.run_id,)).fetchone()
        assert row['run_status'] == row['current_stage'] == 'partial'
        assert '主机 2/10' in row['error_message']
        assert conn.execute("SELECT COUNT(*) FROM inspection_runs WHERE run_status='success'").fetchone()[0] == 0
    assert state.context['environment_info']['collection_quality']['state'] == 'partial'
    assert state.context['history_comparison']['state'] != 'ready'


def test_service_preserves_partial_state_and_available_reports(synthetic_run, monkeypatch, tmp_path):
    from vstacklens.application.inspection_service import DesktopInspectionConfig, InspectionService, InspectionState
    state = synthetic_run
    objects = [{'object_type': 'vCenter', 'object_key': 'vc', 'object_name': 'vc', 'properties': {'connected': True}}]
    objects += [{'object_type': 'VirtualMachine', 'object_key': f'vm-{i}', 'object_name': f'vm-{i}',
                 'properties': {'collection_status': 'failed' if i < 2 else 'collected'}} for i in range(10)]
    monkeypatch.setattr(state.runner, '_collect_with_progress', lambda *args: {'objects': objects})
    service = InspectionService(config_path=tmp_path / 'settings.json', runner=state.runner)
    cfg = DesktopInspectionConfig(vcenter='offline.invalid', username='reader', password='synthetic-value',
                                  db_path=state.request.db_path, rulepack_path=state.request.rulepack_path,
                                  report_output_dir=tmp_path / 'reports')
    result = service.run_vcenter_inspection(cfg, persist_config=False)
    assert result.state == InspectionState.PARTIAL and result.stage == 'partial'
    assert '虚拟机 2/10' in result.error
    assert all(path and path.is_file() for path in (result.report_path, result.docx_path, result.pdf_path))
    assert service.get_history_comparison(cfg.db_path).state != 'ready'


def test_report_notice_is_shared_without_changing_source_document():
    from vstacklens.reports.document_output import add_collection_notice
    source = {'opening': {'conclusion': '健康', 'statistics': '原统计'},
              'metadata': {'report_context': {'health_score': {'label': '健康', 'score': 99},
                                              'customer_caliber': {'health': {'label': '健康', 'assessment_limited': False}}}}}
    report = SimpleNamespace(report_presentation={'collection_partial': '本次巡检部分完成：主机 2/10 个未能完整采集。'})
    result = add_collection_notice(source, report)
    assert result['opening']['conclusion'] == '评估受限'
    context = result['metadata']['report_context']
    assert context['health_score'] == {'label': '评估受限', 'score': 99, 'assessment_limited': True}
    assert context['customer_caliber']['health'] == {'label': '评估受限', 'assessment_limited': True}
    assert '主机 2/10' in result['opening']['statistics']
    assert source['opening'] == {'conclusion': '健康', 'statistics': '原统计'}
    source['opening']['conclusion'] = '关注'
    source['metadata']['report_context']['health_score']['label'] = '关注'
    source['metadata']['report_context']['customer_caliber']['health']['label'] = '关注'
    limited = add_collection_notice(source, report)
    assert limited['opening']['conclusion'] == '关注'
    assert limited['metadata']['report_context']['customer_caliber']['health'] == {'label': '关注', 'assessment_limited': True}


def test_partial_notice_reaches_first_page_of_all_three_real_engines(tmp_path, monkeypatch):
    import json
    import re
    import pymupdf
    from docx import Document
    from test_pdf_report import _report
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.exporter import ReportExportEngine
    from vstacklens.reports.pdf_report import PdfReportEngine

    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'disabled')
    report, context = _report()
    reason = '本次巡检部分完成：主机 2/10 个未能完整采集（读取权限不足）。'
    report.report_presentation['collection_partial'] = reason
    html, _ = HtmlReportPackageBuilder().render(report, context, tmp_path / 'html')
    word, _, _ = ReportExportEngine().render(report, tmp_path / 'report.docx')
    pdf = PdfReportEngine().render(report, tmp_path / 'report.pdf', report_context=context)
    html_text = html.read_text(encoding='utf-8')
    payload = json.loads(re.search(r'<script id="document-data" type="application/json">(.*?)</script>', html_text, re.S).group(1))
    assert reason in payload['opening']['statistics']
    word_text = '\n'.join(Document(word).element.xpath('//w:t/text()'))
    assert reason in word_text
    with pymupdf.open(pdf) as document:
        assert reason in document[0].get_text().replace('\n', '')
