from vstacklens.products.reporting import _attention_objects, build_integrated_report, product_report_view
from test_product_report_concise import graded_module


def test_unexplained_unknown_rows_are_not_customer_faults_but_down_is_retained():
    assert _attention_objects({'state': 'unknown'}, '实验NSX', 'E-1') == []
    known = _attention_objects({'registration_status': 'unknown'}, '实验NSX', 'E-1')
    assert len(known) == 1 and known[0]['state'] == '登记状态：资料不足'
    down = _attention_objects({'state': 'DOWN'}, '实验NSX', 'E-1')
    assert len(down) == 1 and down[0]['state'] == '停止'


def test_real_faults_are_preserved_even_if_the_same_object_has_an_unknown_field():
    rows = _attention_objects({'name': 'member-one', 'state': 'UNKNOWN', 'link_status': 'DOWN'}, '实验NSX', 'E-1')
    assert len(rows) == 1 and rows[0]['object'] == 'member-one' and rows[0]['state'] == '停止'


def test_product_scope_has_no_internal_catalog_codes_and_statistics_are_separate():
    target, module = graded_module('nsx')
    report = build_integrated_report('offline-status', [target], [module], '离线统计')
    view = product_report_view(report)
    tables = view['sections'][0]['body']['tables']
    scope = next(t for t in tables if t['title'] == '概况与检查范围')
    actual = next(row[1] for row in scope['rows'] if row[0] == '实际范围')
    assert 'A2 ' not in actual and 'B1 ' not in actual
    statistics = next(t for t in tables if t['title'] == '检查结果')
    assert not any('仅展示 / 原生告警检查 / 范围外' in row[0] for row in statistics['rows'])
    labels = [row[0] for row in statistics['rows']]
    for label in ('仅展示', '原生告警检查', '不涉及或范围外'):
        assert labels.count(label) <= 1
