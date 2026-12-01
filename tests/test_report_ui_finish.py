from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QTableWidget, QBoxLayout, QTableWidgetItem
from types import SimpleNamespace

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service
from test_ui_repair_home_cache import model as home_model
from vstacklens.desktop.app import MainWindow, configure_chinese_font


def window_for(tmp_path, app):
    configure_chinese_font(app)
    service = make_service(tmp_path / 'isolated-profile', 'dark')
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.resize(1707, 960)
    window.show()
    wait_for_refresh(window, app)
    return window


def test_ui01_cached_data_is_published_with_its_layout_in_one_gui_operation(tmp_path, qt_application_lifetime, monkeypatch):
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    home = window.home_page
    original = home._apply_model
    seen = []
    def apply(model):
        seen.append(home.updatesEnabled())
        original(model)
    monkeypatch.setattr(home, '_apply_model', apply)
    try:
        home.set_model(home_model())
        assert seen == [False] and home.updatesEnabled()
        assert home.kpis.isVisible() and home.sections.isVisible()
        assert home.resource_row.isVisible() and home.sections.height() > 0
        assert home.resource_row.height() >= home.resource_row.sizeHint().height()
        # A direct native grab exercises the next paint without a timer delay.
        assert not home.grab().isNull()
        for cell in home.kpis.cells.values():
            assert cell.value.height() >= cell.value.fontMetrics().height()
            assert cell.value.width() >= cell.value.fontMetrics().horizontalAdvance(cell.value.text())
        home.setUpdatesEnabled(False)
        home.set_model(home_model())
        assert not home.updatesEnabled()
        home.setUpdatesEnabled(True)
        window.setUpdatesEnabled(False)
        home.setUpdatesEnabled(True)
        home.set_model(home_model())
        window.setUpdatesEnabled(True)
        assert home.updatesEnabled()
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def completion_model():
    model = home_model()
    model['health_label'] = '评估受限'
    model['caliber'] = {'problem_count': 0, 'affected_total': 0, 'counts': {'P1': 0, 'P2': 0, 'P3': 0}}
    model['comparison'] = {'timestamp': '2026-11-03T00:00:00Z', 'resolved': 0, 'new': 0, 'worse': 0}
    model['problem_rows'] = []
    return model


def test_ui02_summary_and_delivery_share_a_row_and_empty_comparison_has_no_table(tmp_path, qt_application_lifetime):
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    try:
        window._open_standard_inspection()
        model = completion_model()
        window._nov_terminal = SimpleNamespace(run_id=model['run_id'], stage='success')
        window._nov_standard_states.setCurrentIndex(2)
        window._nov_render_completion(model)
        window._nov_inspection_band('wide')
        app.processEvents()
        title_row = window._v5_result_title
        assert window._nov_result_row.direction() == QBoxLayout.LeftToRight
        assert title_row.direction() == QBoxLayout.LeftToRight
        assert title_row.itemAt(0).widget() is window._v5_result_name
        assert title_row.itemAt(1).widget() is window._nov_result_buttons_body
        completion = window._nov_standard_states.currentWidget()
        assert not any(table.isVisible() and table.rowCount() == 0 for table in completion.findChildren(QTableWidget))
        summary_labels = {label.text() for label in window._nov_result_card.findChildren(QLabel) if label.isVisible()}
        assert {'比上次（11-03）', '解决 0', '新增 0', '变差 0'} <= summary_labels
        assert window._nov_result_card.box.contentsMargins().left() == 16
        window._nov_inspection_band('narrow')
        app.processEvents()
        assert window._nov_result_row.direction() == QBoxLayout.TopToBottom
        assert title_row.direction() == QBoxLayout.TopToBottom
        assert window._nov_result_card.height() < 200
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_ui03_idle_upgrade_has_one_waiting_message_and_no_instruction_line(tmp_path, qt_application_lifetime):
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    try:
        window.go_to_module('upgrade_compat')
        window._nov_upgrade_sync()
        app.processEvents()
        assert window._nov_upgrade_waiting.isVisible()
        assert window._nov_upgrade_waiting.text() == '等待检查'
        assert not window._nov_upgrade_table.isVisible()
        assert not window.upgrade_stage_label.isVisible()
        assert not window.upgrade_status_label.isVisible()
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_ui04_settings_cards_finish_at_content_height(tmp_path, qt_application_lifetime):
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    try:
        window.go_to_module('settings')
        app.processEvents()
        scroll = window._nov_settings_stack.widget(0)
        card = scroll.widget().layout().itemAt(0).widget()
        assert card.height() < scroll.viewport().height() - 50
        for index in range(window._nov_settings_stack.count()):
            column = window._nov_settings_stack.widget(index).widget()
            assert column.layout().itemAt(0).widget().objectName() == 'sectionCard'
            assert column.layout().itemAt(1).spacerItem() is not None
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_ui05_asset_details_do_not_fill_the_unused_vertical_space(tmp_path, qt_application_lifetime):
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    try:
        window.go_to_module('asset_center')
        window.asset_table.setRowCount(1)
        item = QTableWidgetItem('脱敏主机')
        item.setData(Qt.UserRole, {'object_type': 'HostSystem', 'object_name': '脱敏主机', 'object_key': 'host-one',
                                 'properties': {'connection_state': 'connected', 'host_memory_capacity_mb': 65536}})
        window.asset_table.setItem(0, 0, item)
        window.asset_table.setCurrentCell(0, 0)
        window._modern_asset_selected()
        app.processEvents()
        column = window._nov_asset_scroll.widget()
        assert column.layout().itemAt(0).widget() is window._nov_asset_card
        assert column.layout().itemAt(1).spacerItem() is not None
        assert window._nov_asset_card.height() < window._nov_asset_scroll.viewport().height() - 50
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def test_ui06_report_title_is_one_line_with_original_tooltip_even_at_a_narrow_width(tmp_path, qt_application_lifetime):
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    try:
        window.go_to_module('report_center')
        title = '返修示例客户虚拟化巡检-mock-vcenter.local-20261105-1556'
        control = window._nov_report_title
        control.setText(title)
        window.report_splitter.show()
        window._nov_report_card.show()
        window._nov_report_scroll.show()
        app.processEvents()
        assert not control.wordWrap() and control.toolTip() == title
        assert control.width() >= control.fontMetrics().horizontalAdvance(title)
        window.resize(1165, 960)
        app.processEvents()
        assert not control.wordWrap() and control.toolTip() == title
        control.setText('客户&amp;环境')
        assert control.toolTip() == '客户&amp;环境'
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def historical_items():
    from dataclasses import fields, MISSING
    from vstacklens.application.inspection_service import PlatformFindingItem
    result = []
    for index, value in enumerate((18, 59, 28)):
        data = {field.name: '' for field in fields(PlatformFindingItem) if field.default is MISSING and field.default_factory is MISSING}
        data.update(finding_id=f'finding-{index}', rule_id='VSL-VM-001', rule_name='虚拟机快照状态',
                    title='虚拟机存在超期快照', risk_level='P1', object_type='VirtualMachine', object_name=f'脱敏虚拟机{index}',
                    current_observed=str(value), expected_state='<7', remediation='确认快照用途后，在维护窗口删除或合并无用快照。',
                    affected_components=[], raw_evidence={}, has_structured_evidence=True, status='failed', category_id='VM-SNAPSHOT')
        result.append(PlatformFindingItem(**data))
    return result


def test_ui07_historical_advice_is_grouped_and_expands_all_saved_objects_without_mutation(tmp_path, qt_application_lifetime):
    from copy import deepcopy
    from dataclasses import asdict
    from vstacklens.desktop.risk_display import historical_advice_groups
    app = qt_application_lifetime
    window = window_for(tmp_path, app)
    items = historical_items()
    category = {'title': '虚拟机存在超期快照', 'priority': 'P1', 'affected_object_count': 3}
    before = deepcopy([asdict(item) for item in items])
    try:
        window.go_to_module('risk_center')
        window._show_historical_advice(category, items)
        window._nov_risk_scroll.show()
        app.processEvents()
        assert window.risk_advice.text().count(items[0].remediation) == 1
        assert '共 3 个对象' in window.risk_advice.text()
        fold = window._nov_historical_objects.layout().itemAt(0).widget()
        assert fold.body.isHidden() and fold.body.rowCount() == 3
        fold.toggle.click()
        assert not fold.body.isHidden()
        assert fold.body.item(2, 0).text() == '脱敏虚拟机2'
        assert [asdict(item) for item in items] == before
        assert len(historical_advice_groups(items, category)) == 1
    finally:
        window._begin_exit()
        wait_for_exit(window, app)
