"""Product result rows follow settled viewport widths; no live devices or large HCL."""
from copy import deepcopy

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from shiboken6 import isValid

from product_result_ui_helpers import open_target
from test_product_desktop import product_window
from test_product_management_ui import save_management
from qt_refresh_utils import wait_for_refresh
from vstacklens.products import store


def settle(app):
    for _ in range(4):
        app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        QTest.qWait(15)


def seed(db, target_id, product, *, long=False):
    run_id = 'row-height-ui-' + product
    module = save_management(db, target_id, run_id, product)
    if long:
        module['target_name'] = '同一客户管理控制器的长名称-' * 4
        module['checks'][1]['title'] = '管理服务及覆盖限制必须完整保留中文长名称与证据说明，' * 12
        store.save_module(db, run_id, module)
    return run_id, deepcopy(store.load_run(db, run_id))


def assert_current_rows(panel, expected):
    table = panel.table
    assert table.isVisible() and table.viewport().width() > 0
    assert table.rowCount() == len(expected)
    assert table.horizontalScrollBar().maximum() == 0
    assert table.verticalScrollBarPolicy() == Qt.ScrollBarAlwaysOff
    for index, check in enumerate(expected):
        item = table.item(index, 0)
        assert item.text() == item.toolTip() == check["title"]
        assert table.rowHeight(index) >= table.fontMetrics().height()
    assert panel.selected_title.wordWrap()


@pytest.mark.parametrize('hidden_load', [False, True])
def test_first_avi_results_remeasure_after_page_show(product_window, qt_application_lifetime, hidden_load):
    w, db, ids = product_window
    run_id, original = seed(db, ids["avi"], "avi")
    w.resize(1366, 768)
    if hidden_load:
        w.go_to_module("dashboard")
        w._refresh_all_data()
        wait_for_refresh(w, qt_application_lifetime)
        assert not w._nov_asset_card.isVisible()
    panel = open_target(w, ids["avi"], run_id)
    assert_current_rows(panel, original["modules"][0]["checks"])
    assert store.load_run(db, run_id) == original


def test_long_rows_grow_and_shrink_on_real_window_resize(product_window, qt_application_lifetime):
    w, db, ids = product_window
    run_id, original = seed(db, ids["avi"], "avi", long=True)
    w.resize(1366, 768)
    panel = open_target(w, ids["avi"], run_id)
    panel.table.setCurrentCell(1, 0)
    expected = original["modules"][0]["checks"]
    title = expected[1]["title"]
    heights = []
    for width, height in ((1366, 768), (1920, 1080), (1366, 768)):
        w.resize(width, height)
        settle(qt_application_lifetime)
        assert_current_rows(panel, expected)
        assert panel.table.item(1, 0).toolTip() == panel.selected_title.text() == title
        assert panel.selected_title.isVisible() and panel.selected_title.wordWrap()
        required = panel.selected_title.heightForWidth(panel.selected_title.width())
        assert required > panel.selected_title.fontMetrics().height()
        assert panel.selected_title.height() >= required
        heights.append(required)
    assert heights[0] >= heights[1] and heights[0] == heights[2]
    assert store.load_run(db, run_id) == original


def test_refresh_and_product_switch_preserve_current_check_and_scroll(product_window, qt_application_lifetime):
    w, db, ids = product_window
    avi_run, original = seed(db, ids["avi"], "avi", long=True)
    nsx_run, _ = seed(db, ids["a"], "nsx")
    w.resize(1165, 780)
    panel = open_target(w, ids["avi"], avi_run)
    panel.table.setCurrentCell(2, 0)
    panel.details.toggle.click()
    settle(qt_application_lifetime)
    bar = w._nov_asset_scroll.verticalScrollBar()
    bar.setValue(bar.maximum())
    previous = bar.value()
    assert previous > 0 and panel.facts.text().startswith("资料不足")
    label = w._asset_product_history.currentText()
    w._modern_asset_selected()
    settle(qt_application_lifetime)
    assert w._product_evidence_panel.table.currentRow() == 2
    assert bar.value() == previous and label == w._asset_product_history.currentText()
    other = open_target(w, ids["a"], nsx_run)
    assert other.view["module"]["target_id"] == ids["a"]
    restored = open_target(w, ids["avi"], avi_run)
    assert restored.view["module"]["target_id"] == ids["avi"]
    assert restored.table.currentRow() == 2 and restored.facts.text().startswith("资料不足")
    assert w._asset_product_history.currentText() == label and bar.value() == previous
    assert store.load_run(db, avi_run) == original


def test_empty_results_do_not_leave_old_rows_or_details(product_window, qt_application_lifetime):
    w, db, ids = product_window
    run_id, original = seed(db, ids["avi"], "avi")
    panel = open_target(w, ids["avi"], run_id)
    panel.status_filter.setCurrentIndex(panel.status_filter.findData("abnormal"))
    settle(qt_application_lifetime)
    assert panel.table.rowCount() == 0
    assert not panel.facts.text() and not panel.selected_title.text() and not panel.engineer.toPlainText()
    assert panel.empty.isVisible()
    w.resize(1920, 1080)
    panel.status_filter.setCurrentIndex(0)
    settle(qt_application_lifetime)
    assert not panel.empty.isVisible()
    assert_current_rows(panel, original["modules"][0]["checks"])


def test_queued_reflow_is_coalesced_and_stops_when_table_is_destroyed(product_window, qt_application_lifetime):
    w, db, ids = product_window
    avi_run, _ = seed(db, ids["avi"], "avi")
    nsx_run, original = seed(db, ids["a"], "nsx")
    previous = open_target(w, ids["avi"], avi_run)
    previous.table.setCurrentCell(2, 0)
    for size in ((1366, 768), (1920, 1080), (1165, 780)):
        w.resize(*size)
        w._modern_asset_selected()
    current = open_target(w, ids["a"], nsx_run)
    settle(qt_application_lifetime)
    assert not isValid(previous)
    assert isValid(current) and current is w._product_evidence_panel
    assert w._asset_product_history.currentData() == nsx_run
    assert current.view["module"]["target_id"] == ids["a"] and current.table.currentRow() == 0
    assert_current_rows(current, original["modules"][0]["checks"])
