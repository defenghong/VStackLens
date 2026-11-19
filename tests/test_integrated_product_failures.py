from copy import deepcopy
import json

import pytest

from test_integrated_product_grades import graded_module
from test_product_reports import legacy_report, target
from vstacklens.products.model import make_check, new_module, finish_module
from vstacklens.products.reporting import build_integrated_report, product_report_view, NoValidInspectionData


@pytest.mark.parametrize('kind,status,text', [
    ('timeout', 'collection_failed', '超时'), ('permission', 'permission_denied', '权限不足'),
    ('authentication', 'collection_failed', '身份认证未通过'), ('unsupported', 'unsupported', '接口明确不支持')])
def test_n03_selected_failure_keeps_a_section_and_reason_but_never_counts_as_a_problem(kind, status, text):
    t = target('nsx', 'failed-target')
    module = new_module(t)
    module['errors'] = [{'kind': kind, 'reason': 'offline controlled failure', 'stage': 'connection'}]
    module['checks'] = [make_check('execution.failure', '目标读取', status)]
    module = finish_module(module)
    before = deepcopy(module)
    report = build_integrated_report('mixed-run', [target('vcenter', 'vc'), t], [module], '综合报告', legacy_report=legacy_report())
    view = product_report_view(report)
    assert len(view['sections']) == 1
    assert '以下检查资料不足' in view['sections'][0]['body']['conclusion']
    assert text in view['sections'][0]['body']['conclusion']
    assert view['overall']['counts']['P1'] == 0
    assert view['sections'][0]['body']['product_risks']['problem_count'] == 0
    assert module == before


def test_unselected_products_have_no_section_and_cannot_be_injected_by_a_stray_result():
    nsx_target, nsx = graded_module('nsx')
    avi_target, avi = graded_module('avi')
    report = build_integrated_report('only-nsx', [nsx_target], [nsx], '综合报告')
    view = product_report_view(report)
    assert [s['product'] for s in view['sections']] == ['nsx']
    assert 'AVI' not in ' '.join(s['product_name'] for s in view['sections'])
    with pytest.raises(ValueError, match='不属于本次选择'):
        build_integrated_report('injected', [nsx_target], [nsx, avi], '综合报告')


def test_all_failed_products_do_not_create_an_empty_healthy_report():
    t = target('avi', 'failed-only')
    module = new_module(t)
    module['checks'] = [make_check('execution.failure', '目标读取', 'collection_failed')]
    with pytest.raises(NoValidInspectionData):
        build_integrated_report('all-failed', [t], [finish_module(module)], '综合报告')
