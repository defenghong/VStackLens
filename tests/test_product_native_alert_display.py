from copy import deepcopy

import pytest

from vstacklens.products.native_alerts import native_alert_display
from vstacklens.products.check_policy import assess_check
from vstacklens.products.model import make_check
from vstacklens.products.customer_text import audit_customer_view
from vstacklens.products.reporting import product_report_view
from test_product_manager_reporting import fixture
from test_product_risk_policy import NSX


@pytest.mark.parametrize('kind,title', [('manager_memory_usage_high', 'Manager 内存使用率过高'),
                                       ('remote_logging_not_configured', '未配置远程日志服务器')])
def test_known_alarm_type_uses_chinese_and_resolves_node_name(kind, title):
    node = '44280042-cd04-8981-1a4c-2b1bcc7d60b6'
    module = {'product': 'nsx', 'target_name': '实验NSX', 'target_identity': {'node_uuid': node, 'hostname': 'nsx-manager'}}
    alert = {'event_type': kind, 'node_id': node, 'description': 'The original long English description has node ' + node}
    before = deepcopy(alert)
    display = native_alert_display(module, alert)
    assert display['type'] == title and display['object'] == 'nsx-manager'
    assert 'original' not in display['description'] and node not in str(display)
    assert '对象标识见工程证据' not in str(display)
    assert alert == before


def test_unknown_type_uses_a_chinese_category_and_points_to_the_management_page():
    display = native_alert_display({'product': 'avi', 'target_name': 'Controller'}, {
        'name': 'CUSTOM_ALERT', 'event_type_display_name': 'Custom Device Alert Type',
        'description': 'This long original English sentence stays only in engineering evidence.'})
    assert display['type'] == '设备运行提醒'
    assert 'AVI Controller 告警页面' in display['description']
    assert 'Custom Device Alert Type' not in str(display)


def test_unknown_node_uuid_is_removed_instead_of_replaced_with_internal_copy():
    display = native_alert_display({'product': 'nsx', 'target_name': 'Manager'}, {
        'object_name': '44280042-cd04-8981-1a4c-2b1bcc7d60b6'})
    assert display['object'] == 'Manager'


def test_uuid_in_explicit_object_name_resolves_before_it_is_removed():
    node = '44280042-cd04-8981-1a4c-2b1bcc7d60b6'
    module = {'product': 'nsx', 'target_name': '实验NSX', 'target_identity': {'node_uuid': node, 'hostname': 'nsx-manager'}}
    assert native_alert_display(module, {'object_name': node})['object'] == 'nsx-manager'


def test_identifier_shaped_parts_of_captured_names_and_paths_are_preserved():
    from vstacklens.products.customer_text import client_text
    from vstacklens.products.reporting import _body_identifier

    identifier = '44280042-cd04-8981-1a4c-2b1bcc7d60b6'
    name = 'NSX-backup-' + identifier
    path = '/infra/segments/' + identifier
    assert native_alert_display({'product': 'nsx'}, {'object_name': name})['object'] == name
    for value in (name, path):
        assert client_text(value) == _body_identifier(value) == value
    assert _body_identifier(identifier) == '对象标识见证据'


def test_native_alerts_keep_evidence_and_show_unified_grades():
    alerts = [{'status': 'OPEN', 'severity': 'MEDIUM', 'event_type': 'manager_memory_usage_high',
               'description': 'The memory usage on Manager node has reached the high threshold.'},
              {'status': 'OPEN', 'severity': 'HIGH', 'event_type_display_name': 'Unmapped Custom Alarm Type',
               'description': 'This sentence must be absent from the customer report.'}]
    report = fixture('nsx', alerts=alerts)
    module = report.product_modules[0]
    check = make_check('nsx.alarms', '设备告警', 'attention', values={'native_alerts': alerts},
                       sources=module['checks'][0]['sources'], completeness='complete')
    definition = next(row for row in NSX if row['id'] == check['check_id'])
    module['checks'].append(assess_check(check, definition, module))
    original = deepcopy(report.product_modules)
    view = product_report_view(report)
    table = next(t for t in view['sections'][0]['body']['tables'] if t.get('role') == 'native_alerts')
    assert len(table['rows']) == 2 and table['rows'][0][2] == '中'
    assert table['rows'][1][1] == '管理设备告警'
    assert table['rows'][1][2] == '高'
    assert not audit_customer_view(view)['issues']
    assert view['overall']['counts'] == {'P1': 0, 'P2': 1, 'P3': 1}
    assert report.product_modules == original
