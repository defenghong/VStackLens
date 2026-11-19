from copy import deepcopy
from datetime import datetime, timezone

import pytest

from test_product_reports import legacy_report, source, target
from vstacklens.desktop.product_evidence import risk_product_checks
from vstacklens.products.check_policy import assess_check
from vstacklens.products.model import make_check, new_module, finish_module
from vstacklens.products.reporting import build_integrated_report, product_report_view, validate_product_coverage, build_product_evidence
from vstacklens.products.customer_report import overall_summary
from vstacklens.products.nsx import CHECK_MATRIX as NSX
from vstacklens.products.avi import CHECK_MATRIX as AVI
from vstacklens.reports.pdf_report import PdfReportEngine


def quorum_loss(node_id):
    return {'actual_deployed_count': 1, 'manager_membership_complete': True,
            'nodes': [{'id': node_id, 'runtime': {'mgmt_cluster_status': {'status': 'DOWN'}}}]}


def graded_module(product, count=1):
    t = target(product, 'target-' + product)
    module = new_module(t)
    module['version'] = '4.2.3' if product == 'nsx' else '30.2.5'
    cid = 'nsx.cluster' if product == 'nsx' else 'AVI-C4'
    definition = next(row for row in (NSX if product == 'nsx' else AVI) if row['id'] == cid)
    for index in range(count):
        node_id = f'node-{index}'
        title = '管理节点异常' if product == 'nsx' else '虚拟服务异常'
        check = make_check(cid + (':' + str(index) if product == 'avi' else ''), title, 'abnormal',
                           values=quorum_loss(node_id) if product == 'nsx' else {'runtime': {'state': 'OPER_DOWN'}},
                           sources=[source()], object_id=node_id, object_name='脱敏节点' + str(index))
        module['checks'].append(assess_check(check, definition, module))
    return t, finish_module(module)


@pytest.mark.parametrize('products', [('nsx',), ('avi',), ('nsx', 'avi')])
def test_n02_selected_products_share_the_overall_grade_and_body_in_all_format_models(products):
    targets, modules = zip(*(graded_module(product) for product in products))
    original = legacy_report()
    before = original.model_dump()
    report = build_integrated_report('integration-test', [target('vcenter', 'vc'), *targets], list(modules), '离线综合报告', legacy_report=original)
    view = product_report_view(report)
    expected = overall_summary(report)
    assert [section['product'] for section in view['sections']] == list(products)
    assert view['overall']['counts'] == expected['counts']
    assert view['overall']['counts']['P1'] == len(products)
    assert '总体结论：需优先处理' in view['summary']
    assert view['priority_rows'][0][0] == 'P1' and view['priority_rows'][0][3] == '本周内'
    assert original.model_dump() == before
    for section in view['sections']:
        body = section['body']
        assert body['graded'] and body['product_risks']['affected_total'] == 1
        assert any(table['title'] == '检查结果' for table in body['tables'])
        assert any(table['title'].startswith('设备自身告警') for table in body['tables'])
        assert any(table.get('role') == 'graded_objects' for table in body['tables'])
    # Formal model validation continues to prove every check and source record.
    assert validate_product_coverage(report, view, build_product_evidence(report))['original_modules_equal']
    assert PdfReportEngine()._pdf_product_view(report)['overall'] == view['overall']


def test_pdf_has_five_object_representatives_but_shared_word_html_body_retains_every_object():
    t, module = graded_module('avi', 8)
    report = build_integrated_report('integration-long', [t], [module], '离线综合报告')
    view = product_report_view(report)
    full = next(table for table in view['sections'][0]['body']['tables'] if table.get('role') == 'graded_objects')
    assert len(full['rows']) == 8
    pdf_view = PdfReportEngine()._pdf_product_view(report)
    short = next(table for table in pdf_view['sections'][0]['body']['tables'] if table.get('role') == 'graded_objects')
    assert len(short['rows']) == 5 and short['object_total'] == 8
    assert len(full['rows']) == 8


def test_risk_entry_uses_saved_highest_grade_and_does_not_grade_old_results():
    _, module = graded_module('nsx')
    checks = risk_product_checks(module)
    assert checks[0]['risk_level'] == 'P1' and checks[0]['object_name'] == '脱敏节点0'
    old = deepcopy(module)
    old['checks'][0].pop('risk_assessment')
    assert not risk_product_checks(old)[0].get('risk_level')


def test_desktop_overall_includes_saved_product_risks_once_and_preserves_the_original_vcenter_judgment():
    from vstacklens.products.risk_summary import with_product_summary
    _, module = graded_module('nsx')
    model = {'health_label': '健康', 'caliber': {'counts': {'P1': 0, 'P2': 0, 'P3': 0},
        'problem_count': 0, 'affected_total': 0, 'categories': [], 'health': {'label': '健康'}}, 'attention': []}
    before = deepcopy((model, module))
    combined = with_product_summary(model, [module])
    assert combined['caliber']['counts']['P1'] == 1 and combined['health_label'] == '危险'
    assert combined['caliber']['problem_count'] == 1
    assert combined['vcenter_caliber']['health']['label'] == '健康'
    assert combined['attention'][0]['kind'] == 'P1'
    assert with_product_summary(combined, [module])['caliber']['problem_count'] == 1
    assert (model, module) == before
    unknown = deepcopy(model)
    unknown['caliber']['counts'] = {}
    unknown['caliber']['problem_count'] = None
    unknown['caliber']['affected_total'] = None
    partial = with_product_summary(unknown, [module])
    assert partial['caliber']['problem_count'] is None and partial['caliber']['affected_total'] is None
    assert partial['health_label'] == '危险' and partial['caliber']['health']['assessment_limited']


def test_formal_product_service_publishes_all_formats_with_saved_grades_and_clears_session_credentials(tmp_path):
    from vstacklens.application.integrated_inspection import IntegratedInspectionRequest, IntegratedInspectionService
    from vstacklens.products import store
    from vstacklens.products.model import SessionCredential, make_source
    from vstacklens.products.management_scope import mark_management_scope
    db = tmp_path / 'isolated.db'
    store.ensure_product_schema(db)
    identifier = store.save_target(db, product='nsx', name='离线管理环境', address='nsx.example.invalid', customer_name='离线客户')
    selected = next(t for t in store.list_targets(db) if t.target_id == identifier)
    secret = 'one-session-secret-98212'
    request = IntegratedInspectionRequest(db, tmp_path / 'outputs', [selected],
                                         {identifier: SessionCredential('offline-admin', secret)})
    def collector(target, credential, **kwargs):
        module = new_module(target)
        mark_management_scope(module)
        check = make_check('nsx.cluster', '集群运行状态', 'abnormal', values=quorum_loss('node-one'),
                           sources=[make_source('/offline/cluster')], object_id='node-one', object_name='离线节点')
        definition = next(row for row in NSX if row['id'] == 'nsx.cluster')
        module['checks'] = [assess_check(check, definition, module)]
        return finish_module(module)
    result = IntegratedInspectionService(collectors={'nsx': collector}).run(request)
    assert result.state == 'completed', (result.html_error, result.docx_error, result.pdf_error)
    assert result.risk_summary['P1'] == 1 and result.customer_caliber['health']['label'] == '需优先处理'
    assert result.report_path.is_file() and result.docx_path.is_file() and result.pdf_path.is_file()
    assert result.report_dir.name == result.report_path.stem == result.docx_path.stem == result.pdf_path.stem
    assert not request.credentials
    for path in result.report_dir.rglob('*'):
        if path.is_file():
            assert secret.encode() not in path.read_bytes()
