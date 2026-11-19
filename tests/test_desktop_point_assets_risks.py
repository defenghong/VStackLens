from copy import deepcopy
from types import SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service, settle_qt
from vstacklens.application.home_view import _home_sections, build_from_records
from vstacklens.desktop.app import MainWindow
from vstacklens.desktop.november_lists import NovemberListMixin
from vstacklens.desktop.product_inspection import ProductInspectionMixin


@pytest.fixture
def page(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / 'local')
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.resize(1165, 780)
    window.show()
    wait_for_refresh(window, qt_application_lifetime)
    try:
        yield window
    finally:
        window._begin_exit()
        wait_for_exit(window, qt_application_lifetime)


def vm(index, *, template=False):
    return {
        'object_type': 'VirtualMachine', 'object_key': f'vm-{index}', 'object_name': f'VM {index:03}',
        'path': '/Datacenter/VM', 'properties': {
            'vcpu_count': index, 'memory_mb': index * 1024, 'power_state': 'poweredOn',
            'is_template': template, 'storage_committed_bytes': index * 1024 ** 3,
        },
    }


def put_assets(window, records):
    window.go_to_module('asset_center')
    wait_for_refresh(window)
    window._asset_records = records
    window._home_data = _home_sections(build_from_records(records))
    window._home_data.update(run_id='selected', has_data=True)
    window._historical_view = None
    window._product_scope_target_id = None


def test_asset_numeric_sort_covers_all_rows_and_keeps_template_count(page):
    records = [vm(i) for i in range(1, 71)] + [vm(100, template=True)]
    put_assets(page, records)
    page._modern_asset_route('VirtualMachine')
    settle_qt()
    assert '另有 1 个模板' in page._nov_asset_tabs.tabText(1)
    table = page.asset_table
    header = table.horizontalHeader()
    header.setSortIndicator(4, Qt.DescendingOrder)
    settle_qt()
    assert table.item(0, 4).text() == '70'
    assert table.item(0, 0).data(Qt.UserRole)['properties']['vcpu_count'] == 70
    header.setSortIndicator(5, Qt.AscendingOrder)
    settle_qt()
    values = [float(table.item(i, 5).text().removesuffix(' GB')) for i in range(table.rowCount())]
    assert values == sorted(values) and values[0] == 1
    assert header.isSortIndicatorShown()
    assert not any(table.item(i, 0).data(Qt.UserRole)['properties']['is_template'] for i in range(table.rowCount()))


def test_same_row_reopens_vcenter_and_grouped_host_header_is_not_clickable(page):
    center = {'object_type': 'vCenter', 'object_key': 'vc', 'object_name': 'VC', 'path': '/DC',
              'properties': {'version': '8.0'}}
    host = {'object_type': 'HostSystem', 'object_key': 'host', 'object_name': 'Host', 'path': '/DC/Host',
            'properties': {'cluster_name': 'Group'}}
    put_assets(page, [center, host])
    page._modern_asset_route('vCenter')
    settle_qt()
    table = page.asset_table
    table.setCurrentCell(0, 0)
    page._modern_asset_selected()
    page._close_modern_asset_detail()
    assert not page._nov_asset_scroll.isVisible()
    QTest.mouseClick(table.viewport(), Qt.LeftButton, pos=table.visualItemRect(table.item(0, 0)).center())
    settle_qt()
    assert page._nov_asset_scroll.isVisible()
    assert page._nov_asset_selected['object_key'] == 'vc'
    page._close_modern_asset_detail()
    QTest.mouseDClick(table.viewport(), Qt.LeftButton, pos=table.visualItemRect(table.item(0, 0)).center())
    settle_qt()
    assert page._nov_asset_scroll.isVisible()
    page._modern_asset_route('HostSystem')
    assert not table.horizontalHeader().sectionsClickable()
    assert not table.horizontalHeader().isSortIndicatorShown()


@pytest.mark.parametrize('saved,raw,label', [
    ({'state': 'passed'}, 'attention', '通过'),
    ({'state': 'passed', 'limitations': ['尚缺一项资料']}, 'normal', '已读部分通过'),
    ({'state': 'passed'}, 'insufficient_data', '通过'),
    ({'state': 'insufficient'}, 'normal', '资料不足'),
    ({'state': 'not_in_scope'}, 'not_applicable', '不适用'),
    (None, 'normal', '正常'),
])
def test_product_check_status_uses_saved_assessment_and_preserves_legacy(saved, raw, label):
    from vstacklens.desktop.product_presentation import check_presentation
    check = {'check_id': 'nsx.services', 'status': raw, 'title': '管理服务', 'summary': '已读取服务记录', 'values': {}}
    if saved is not None:
        check['risk_assessment'] = saved
    before = deepcopy(check)
    result = check_presentation(check)
    assert result['label'] == label and check == before
    if saved and saved.get('limitations'):
        assert '尚缺一项资料' in result['fact']


def test_risk_report_prefers_exact_parent_and_does_not_fall_back_to_child(tmp_path):
    class Page(NovemberListMixin, ProductInspectionMixin):
        pass
    window = Page()
    window._home_data = {'run_id': 'child'}
    window._historical_view = None
    window._product_scope_target_id = None
    child = tmp_path / 'child.pdf'
    combined = tmp_path / 'combined.pdf'
    child.write_text('child')
    combined.write_text('combined')
    window._desktop_report_formats = {'child': {'PDF': child}}
    parent = {
        'run_id': 'parent', 'target_runs': [{'product': 'vcenter', 'target_id': 'vc', 'legacy_run_id': 'child'}],
        'reports': [{'run_id': 'parent', 'format': 'pdf', 'status': 'success', 'path': str(combined)}],
    }
    window._group_product_data = lambda: {'runs': {'parent': parent}}
    assert window._risk_report_files() == [combined]
    parent['reports'][0]['status'] = 'failed'
    assert window._risk_report_files() == []
    assert '综合报告' in window._risk_report_unavailable
    parent['reports'][0]['status'] = 'success'
    parent['target_runs'][0]['legacy_run_id'] = 'different-child'
    assert window._risk_report_files() == [child]


def test_customer_risk_text_is_the_same_report_projection_without_new_judgments():
    from vstacklens.desktop.risk_customer import customer_risk_projection, customer_risk_views
    from vstacklens.reports.customer_view import build_problem_display

    category = {
        'category_id': 'VM-LONG-POWERED-OFF', 'title': '存在关机的虚拟机', 'priority': 'P3',
        'affected_object_count': 1, 'affected_objects': [
            {'object_type': 'VirtualMachine', 'object_key': 'vm', 'object_name': '业务虚拟机', 'risk_level': 'P3'}],
        'source_rule_ids': ['VSL-VM-018'], 'evidence_items': [],
        'remediation_zh': '联系业务确认保留必要性，无需保留时归档或删除。',
    }
    finding = {'rule_id': 'VSL-VM-018', 'object_type': 'VirtualMachine', 'object_key': 'vm',
               'object_name': '业务虚拟机', 'risk_level': 'P3', 'category_id': category['category_id']}
    model = {'run_id': 'run-a', 'timestamp': '2026-11-12T00:00:00Z', 'caliber': {
        'run_id': 'run-a', 'categories': [category], 'findings': [finding], 'problem_count': 1, 'affected_total': 1,
    }}
    records = [{'object_type': 'VirtualMachine', 'object_key': 'vm', 'object_name': '业务虚拟机',
                'properties': {'power_state': 'poweredOff', 'powered_off_days': 25}}]
    original = deepcopy((model, records))
    result = customer_risk_projection(model, records)
    direct = build_problem_display(SimpleNamespace(
        customer_caliber=model['caliber'], asset_inventory={'details': {'VirtualMachine': records}},
        remediation_plan=[]), category, [finding], [])
    shown = result['categories'][category['category_id']]
    assert shown['current'] == direct['current'] and shown['remediation'] == direct['remediation']
    assert '关机状态' in shown['current'] and '建议已开机' not in str(shown)
    assert result['problem_count'] == 1 and result['affected_total'] == 1
    assert (model, records) == original
    past = SimpleNamespace(model={**model, 'run_id': 'old', 'caliber': {**model['caliber'], 'run_id': 'old'}},
                           asset_records=records)
    views = customer_risk_views(model, records, past)
    assert set(views) == {'run-a', 'old'}


def test_missing_inventory_does_not_block_saved_customer_view_or_browse():
    from vstacklens.desktop.risk_customer import customer_risk_projection, customer_risk_views
    model = {'run_id': 'saved', 'caliber': {'categories': [], 'findings': [], 'problem_count': 0}}
    view = customer_risk_projection(model, [{}])
    assert view['problem_count'] == 0 and view['missing_categories'] == []
    assert customer_risk_views(model, [], cached={'saved': view})['saved'] is view


def test_snapshot_projection_keeps_report_units_and_does_not_repeat_current_sentence():
    from vstacklens.desktop.risk_customer import customer_risk_projection
    category = {
        'category_id': 'VM-SNAPSHOT', 'title': '虚拟机存在快照', 'priority': 'P2', 'affected_object_count': 1,
        'affected_objects': [{'object_type': 'VirtualMachine', 'object_key': 'vm', 'object_name': '业务虚拟机',
                              'risk_level': 'P2'}], 'source_rule_ids': ['VSL-VM-001'], 'evidence_items': [],
    }
    finding = {'rule_id': 'VSL-VM-001', 'object_type': 'VirtualMachine', 'object_key': 'vm',
               'object_name': '业务虚拟机', 'risk_level': 'P2', 'category_id': 'VM-SNAPSHOT',
               'rule_name': '虚拟机存在快照', 'title': '虚拟机存在快照', 'status': 'failed'}
    model = {'run_id': 'snap', 'caliber': {'categories': [category], 'findings': [finding]}}
    records = [{'object_type': 'VirtualMachine', 'object_key': 'vm', 'object_name': '业务虚拟机',
                'properties': {'snapshots': [{'name': '业务快照', 'create_time': '2026-09-01T00:00:00Z'}],
                               'snapshot_age_days_max': 62, 'snapshot_chain_depth': 1}}]
    view = customer_risk_projection(model, records)
    assert view['missing_categories'] == []
    item = view['categories']['VM-SNAPSHOT']
    assert '62 天' in str(item['technical'])
    assert '建议低于 7' not in item['current'] and item['count'] == 1
