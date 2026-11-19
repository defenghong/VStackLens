from copy import deepcopy

from test_integrated_product_grades import graded_module
from vstacklens.products.model import make_check
from vstacklens.products.reporting import build_integrated_report, product_report_view


def test_completed_targets_do_not_show_generic_limits_or_a_blank_limit_column():
    target, module = graded_module('nsx')
    original = deepcopy(module)
    report = build_integrated_report('offline-completed', [target], [module], '离线综合报告')
    view = product_report_view(report)
    assert view['targets'][0]['execution'] == '完成' and view['targets'][0]['limits'] == ''
    assert view['target_table']['columns'] == ['产品与目标', '执行状态']
    assert len(view['target_table']['rows'][0]) == 2
    assert view['limitations'] == [] and view['constraints'] == []
    assert '以本节适用性说明' not in str(view) and '格式交付以报告中心' not in str(view)
    assert module == original


def test_partial_target_names_the_missing_check_and_other_rows_keep_limits_blank():
    nsx, complete = graded_module('nsx')
    avi, partial = graded_module('avi')
    partial['checks'].append(make_check('AVI-B9', '备份配置', 'permission_denied', values={}))
    partial['collection_state'] = 'partial'
    partial['limitations'] = ['仅覆盖所选租户']
    report = build_integrated_report('offline-partial', [nsx, avi], [complete, partial], '离线综合报告')
    view = product_report_view(report)
    targets = {target['product']: target for target in view['targets']}
    assert targets['nsx']['execution'] == '完成' and targets['nsx']['limits'] == ''
    assert targets['avi']['execution'] == '部分完成'
    assert view['target_table']['columns'] == ['产品与目标', '执行状态', '检查限制']
    assert view['target_table']['rows'][0][-1] == ''
    assert view['target_table']['rows'][1][-1] == '备份配置读取权限不足。'
    assert view['overall']['counts']['P1'] == 2


def test_saved_policy_copy_is_concise_but_real_missing_scope_and_original_records_remain():
    target, module = graded_module('nsx')
    module['limitations'] = ['没有客户业务基线，不设置统一资源、冗余数量或路由完整性阈值。',
        '实验能力／待真实业务验收；配置和已有状态不证明实际流量、转发或拦截成功。',
        '跨站点、WAF/入侵防护、容器网络与全面策略冲突分析未纳入完整专项判断。',
        '备份配置读取权限不足']
    original = deepcopy(module)
    report = build_integrated_report('offline-policy', [target], [module], '离线综合报告')
    view = product_report_view(report)
    assert '客户业务基线资料不足' not in view['targets'][0]['limits']
    assert '未覆盖：跨站点' in view['targets'][0]['limits']
    assert '备份配置读取权限不足' in view['targets'][0]['limits']
    assert view['targets'][0]['limits'].count('。') == 1
    assert '实际流量、转发或拦截成功' not in str(view['target_table'])
    assert report.product_modules[0]['limitations'] == original['limitations'] and module == original


def test_empty_native_explanations_are_omitted_without_relaxing_object_or_source_validation():
    import pytest
    from vstacklens.products.reporting import build_product_evidence, validate_product_coverage

    target, module = graded_module('nsx')
    report = build_integrated_report('offline-native', [target], [module], '离线综合报告')
    view = product_report_view(report)
    table = next(table for table in view['sections'][0]['body']['tables'] if table['title'] == '需复核状态的具体对象')
    assert '适用性说明' not in table['columns'] and len(table['rows'][0]) == 3
    evidence = build_product_evidence(report)
    assert validate_product_coverage(report, view, evidence)['body_references_valid']
    changed = deepcopy(view)
    actual = next(table for table in changed['sections'][0]['body']['tables'] if table['title'] == '需复核状态的具体对象')
    actual['rows'][0][1] = '与原始记录不同的状态'
    with pytest.raises(ValueError, match='遗漏'):
        validate_product_coverage(report, changed, evidence)


def test_catalog_codes_are_removed_before_joining_titles_but_object_names_remain_literal():
    from test_product_reports import source
    from vstacklens.products.check_policy import assess_check
    from vstacklens.products.model import finish_module
    from vstacklens.products.nsx import CHECK_MATRIX

    target, module = graded_module('nsx')
    check = make_check('nsx.cluster', 'A1 管理节点异常', 'abnormal', values={'cluster': {'state': 'DOWN'}},
                       sources=[source()], object_id='node-one', object_name='A1 Service Name')
    definition = next(row for row in CHECK_MATRIX if row['id'] == 'nsx.cluster')
    module['checks'] = [assess_check(check, definition, module),
                        make_check('nsx.tunnels', 'B3 上联与隧道', 'permission_denied', values={})]
    module = finish_module(module)
    report = build_integrated_report('offline-titles', [target], [module], '离线综合报告')
    view = product_report_view(report)
    assert 'B3' not in view['targets'][0]['execution']
    tables = view['sections'][0]['body']['tables']
    assert not any('A1 管理' in table['title'] for table in tables)
    assert not any('A1 管理' in str(row) or 'B3 上联' in str(row)
                   for table in tables if table['title'] == '概况与检查范围' for row in table['rows'])
    assert any('A1 Service Name' in str(row) for table in tables for row in table['rows'])


def test_unknown_native_status_is_chinese_and_generic_saved_advice_is_not_presented():
    from vstacklens.products.customer_report import specific_risk_copy
    from vstacklens.products.reporting import _status_text

    assert _status_text('unknown') == _status_text('UNKNOWN') == '资料不足'
    assert specific_risk_copy(['结合管理页面核实缺失字段与业务基线。']) == []


def test_vcenter_overview_uses_saved_unavailable_count_in_one_sentence():
    from vstacklens.products.customer_report import target_presentation
    module = {'product': 'vcenter', 'collection_state': 'partial', 'checks': [
        make_check('vcenter.legacy_coverage', '数据覆盖', 'insufficient_data',
                   values={'rule_result_status_summary': {'unavailable': 18, 'error': 0}})],
        'limitations': ['沿用原任务证据。；保留原口径。']}
    assert target_presentation(module) == ('部分完成', '18 项检查资料不足，见 VC／vSAN 专项。')


def test_missing_site_and_double_punctuation_are_cleaned_at_display_boundary():
    from vstacklens.products.customer_text import client_text
    target, module = graded_module('nsx')
    report = build_integrated_report('site-optional', [target], [module], '现场综合报告')
    report.customer_info.site_name = '未指定站点'
    assert product_report_view(report)['site'] == ''
    assert client_text('读取完成。；请补齐期限。') == '读取完成。请补齐期限。'
    assert report.customer_info.site_name == '未指定站点'
