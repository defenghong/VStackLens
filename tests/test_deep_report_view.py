from copy import deepcopy
from types import SimpleNamespace as NS

from test_deep_log_signals import fixture, log_dataset, driver_dataset
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import DeepReport, DeepEntity
from vstacklens.deep.policies import default_threshold_registry
from vstacklens.reports.deep_view import build_deep_view, text
from vstacklens.reports.report_check import audit_view


def real_log_analysis():
    data = fixture()['nfs']
    dataset = log_dataset(data['lines'], data['window'])
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == 'STO-LOG-001')
    analysis = DeepAnalyzer().analyze(dataset, rules=(rule,), thresholds=default_threshold_registry())
    return dataset, analysis


def test_d02_real_log_count_peak_grade_and_time_points_reach_the_view_without_engine_changes():
    dataset, analysis = real_log_analysis()
    original_report, original_dataset = analysis.report.model_dump(), dataset.model_dump()
    view = build_deep_view(analysis, dataset)
    assert len(view['findings']) == 1 and view['findings'][0]['level'] == 'P2'
    assert view['statistics']['levels']['P2'] == 1
    evidence = view['findings'][0]['evidence'][0]['blocks'][0]['rows']
    assert ['次数', '51'] in evidence and ['峰值延迟（毫秒）', '138.2'] in evidence
    assert view['timeline']['events'] and all('T' not in event['time'] for event in view['timeline']['events'])
    assert view['summary']['affectedDisplay'] == '' and not view['summary']['affectedKnown']
    assert view['summary']['maintenance']['value'] == '' and not view['summary']['maintenance']['known']
    assert audit_view(view)['issues'] == []
    assert analysis.report.model_dump() == original_report and dataset.model_dump() == original_dataset


def test_actual_driver_cycles_and_versions_remain_visible_instead_of_only_an_empty_shell():
    dataset = driver_dataset()
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == 'NET-LOG-001')
    analysis = DeepAnalyzer().analyze(dataset, rules=(rule,), thresholds=default_threshold_registry())
    view = build_deep_view(analysis, dataset)
    assert not view['findings']
    [card] = view['historical_attention']
    [detail] = card['object_records']
    values = analysis.report.historical_attention[0].evidence[0].value_summary['value']
    # This redacted fixture contains one genuine two-line cycle, not the full
    # 430 cycles from the separately retained customer dataset.
    assert values['occurrence_count'] == 1 and values['line_count'] == 2
    assert round(values['occurrences_per_minute'], 3) == 0.028
    assert 'link_down_count' not in values
    assert '1 次' in detail[1] and fixture()['driver']['driver_version'] in detail[1]
    assert '未达到定级条件' in card['recovery']
    assert audit_view(view)['issues'] == []


def test_hidden_standard_and_tools_findings_are_not_reintroduced_by_the_report():
    dataset, analysis = real_log_analysis()
    item = analysis.report.findings[0]
    hidden = item.model_copy(update={'finding_id': 'source-hidden', 'report_visible': False, 'duplicates_standard': True})
    tools = item.model_copy(update={'finding_id': 'source-tools', 'rule_id': 'VM-DEEP-003', 'title': 'VMware Tools 未运行'})
    analysis.report.findings.extend([hidden, tools])
    analysis.report.standard_duplicate_summary = {'count': 1}
    view = build_deep_view(analysis, dataset)
    assert len(view['findings']) == 1 and view['standard_findings_count'] == 1
    assert view['standard_count_basis'] == 'duplicate_subset'
    assert '重复的 1 项发现已隐藏' in view['standard_count_text']
    assert view['chains'] == []
    assert build_deep_view(analysis, dataset, standard_findings_count=7)['standard_findings_count'] == 7
    assert build_deep_view(analysis, dataset, standard_findings_count=7)['standard_count_basis'] == 'linked_standard'
    assert len(analysis.report.findings) == 3


def test_s10_coverage_preserves_missing_partial_and_out_of_scope_without_grading_them():
    dataset, analysis = real_log_analysis()
    analysis.report.data_completeness.append({'data_type': '事件资料', 'object': '脱敏主机',
                                             'status': '部分', 'reason': '只保留部分事件记录'})
    view = build_deep_view(analysis, dataset)
    sources = view['environment']['sources']
    assert {row['status'] for row in sources} >= {'missing', 'partial', 'out'}
    assert any('旧数据集未保存原始事件全集' in row['text'] for row in sources)
    assert all('level' not in row for row in sources)
    assert view['summary']['scope_note'] == '部分资料不足，见巡检范围与资料。'


def test_reviewed_normal_events_are_not_fabricated_as_findings_or_graded_issues():
    dataset, analysis = real_log_analysis()
    analysis.report.environment_statistics['normal_drs_migration_count'] = 6
    view = build_deep_view(analysis, dataset)
    table = view['environment']['tables'][0]
    assert ['正常 DRS 迁移', '6 次', '引擎已识别为正常迁移，不作为异常发现'] in table['rows']
    assert len(view['findings']) == 1


def test_missing_counts_stay_unknown_and_literal_zero_is_not_dropped():
    dataset, _ = real_log_analysis()
    view = build_deep_view(DeepReport(), dataset)
    assert view['statistics']['passed'] is None and view['summary']['data_state'] == 'unavailable'
    assert text(0) == '0'


def test_same_name_entities_keep_separate_identities_and_references():
    dataset, analysis = real_log_analysis()
    analysis.report.findings[0].entities = [
        DeepEntity(type='VirtualMachine', stable_id='sample-a', display_ref='同名虚拟机'),
        DeepEntity(type='VirtualMachine', stable_id='sample-b', display_ref='同名虚拟机')]
    view = build_deep_view(analysis, dataset)
    objects = view['findings'][0]['objects']
    assert {obj['source_id'] for obj in objects} == {'sample-a', 'sample-b'}
    assert {obj['name'] for obj in objects} == {'同名虚拟机'}


def test_report_does_not_invent_correlations_from_same_host_or_similar_times():
    dataset, analysis = real_log_analysis()
    original = analysis.report.findings[0]
    analysis.report.findings.append(original.model_copy(update={'finding_id': 'second-same-host', 'rule_id': 'NET-LOG-001'}))
    view = build_deep_view(analysis, dataset)
    assert len(view['findings']) == 2 and view['chains'] == []


def test_historical_object_absence_permissions_and_unverified_resolution_are_not_hidden():
    dataset, analysis = real_log_analysis()
    original = {'title': '原历史问题', 'entities': [{'display_ref': '原主机'}]}
    entries = [{'status': 'OPEN', 'verification_status': 'UNVERIFIED', 'verification_label': label, 'original_finding': original}
               for label in ['对象缺席，不能确认解决', '权限失败', '数据不足', '未复检']]
    entries.append({'status': 'RESOLVED', 'verification_status': 'CONFIRMED_RESOLVED', 'original_finding': original,
                    'resolution_evidence': [{'status': 'PASS', 'evidence_refs': ['same-original-object']} ]})
    entries.append({'status': 'RESOLVED', 'original_finding': original})
    analysis.diagnostic.finding_lifecycle_history = {'entries': entries}
    view = build_deep_view(analysis, dataset)
    assert view['statistics']['historical_verification'] == {'verified_resolved': 1, 'unverified': 5}
    table = next(table for table in view['environment']['tables'] if table['title'] == '历史问题复核边界')
    assert len(table['rows']) == 6 and all(label in str(table) for label in ['对象缺席', '权限失败', '数据不足', '未复检'])
    assert len(view['findings']) == 1 and '不能当作已解决' in str(view['environment']['limitations'])
