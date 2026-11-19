from copy import deepcopy
from pathlib import Path
import pytest

from test_deep_report_formats import healthy_deep_view
from test_deep_report_view import real_log_analysis
from vstacklens.deep.contracts import DeepEntity, DeepReport
from vstacklens.reports.deep_view import build_deep_view
from vstacklens.reports.deep_inspection import render_deep_html
from vstacklens.reports.report_check import ReportCheckError


def test_d03_healthy_empty_and_unavailable_empty_are_distinct(tmp_path):
    healthy = healthy_deep_view()
    good = render_deep_html(healthy, tmp_path / 'healthy')
    dataset, _ = real_log_analysis()
    unavailable = build_deep_view(DeepReport(), dataset)
    bad = render_deep_html(unavailable, tmp_path / 'missing')
    assert unavailable['summary']['headline'] == '资料不足，尚不能形成巡检结论'
    assert '资料不足' in bad.read_text('utf-8') and good.is_file()
    assert healthy['summary']['data_state'] == 'complete'


def test_large_report_retains_every_finding_and_object_before_visual_folding(tmp_path):
    dataset, analysis = real_log_analysis()
    original = analysis.report.findings[0]
    analysis.report.findings = [original.model_copy(deep=True, update={'finding_id': f'expanded-{index}',
        'entities': [DeepEntity(type='VirtualMachine', stable_id=f'object-{n}', display_ref=f'长名称样例虚拟机{n}')
                     for n in range(55)] if index == 0 else original.entities}) for index in range(20)]
    snapshot = analysis.report.model_dump()
    view = build_deep_view(analysis, dataset)
    assert len(view['findings']) == view['statistics']['handle'] == 20
    assert len(view['findings'][0]['objects']) == 55
    assert len({row['id'] for row in view['findings']}) == 20
    assert '55 个对象' in view['findings'][0]['objectsSummary']
    assert analysis.report.model_dump() == snapshot
    with pytest.raises(ReportCheckError, match='文字检查'):
        render_deep_html(view, tmp_path / 'repeated')
    for index, finding in enumerate(analysis.report.findings):
        finding.fact = f'离线对象 {index} 的独立日志记录提示延迟，需要复核该对象。'
        finding.meaning = f'离线对象 {index} 的磁盘响应变慢可能影响该对象的读写操作。'
        finding.verification_guidance = f'核对离线对象 {index} 的已保存日志和设备状态。'
        finding.diagnosis_boundary = f'离线对象 {index} 的后续运行记录资料不足。'
        for evidence in finding.evidence:
            evidence.value_summary['summary'] = f'离线对象 {index} 的日志摘要。'
    unique = build_deep_view(analysis, dataset)
    assert len(unique['findings']) == 20 and len(unique['findings'][0]['objects']) == 55
    assert render_deep_html(unique, tmp_path / 'large').is_file()


def test_only_trends_do_not_become_handling_items_or_confirmed_no_business_impact():
    dataset, analysis = real_log_analysis()
    finding = analysis.report.findings[0].model_copy(update={'category': 'trend'})
    analysis.report.findings = [finding]
    view = build_deep_view(analysis, dataset)
    assert view['statistics']['handle'] == 0 and view['statistics']['trend'] == 1
    assert '趋势关注 1 项' in view['summary']['headline']
    assert view['findings'][0]['level'] is None
    assert '均未影响业务' not in str(view['summary'])


def test_absent_timeline_and_correlations_are_empty_instead_of_mocked_up():
    dataset, analysis = real_log_analysis()
    dataset.raw_events = []
    for finding in analysis.report.findings:
        for evidence in finding.evidence:
            evidence.value_summary.pop('raw_log_evidence', None)
    view = build_deep_view(analysis, dataset)
    assert view['timeline']['events'] == [] and view['chains'] == []
