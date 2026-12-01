"""The closing and report actions use real Qt windows and isolated offline data."""
from contextlib import closing
from dataclasses import replace
import os
from pathlib import Path
import threading
import time

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from shiboken6 import isValid

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service, settle_qt
from test_history_compare import CUSTOMER_ID, SITE_ID
from test_ui_point_special_history import point_window
from test_ui_repair_group_reads import grouped_history
from vstacklens.db.connection import connect
from vstacklens.db.repositories import insert_report
from vstacklens.desktop.app import MainWindow, configure_chinese_font


class ReportRegenerationUnavailable(ValueError):
    pass


def _wait(app, predicate, timeout=12):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        app.processEvents()
        QTest.qWait(10)
        time.sleep(.002)
    assert predicate()


def _capture(window, app, name):
    folder = os.environ.get("VSTACKLENS_CLOSE_UI_CAPTURE")
    if folder:
        settle_qt(app)
        assert (window.width(), window.height()) == (1707, 960)
        assert window.grab().save(str(Path(folder) / name))


@pytest.fixture
def report_window(grouped_history, tmp_path, qt_application_lifetime, monkeypatch):
    _, db, group, a, b = grouped_history
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    app = qt_application_lifetime
    configure_chinese_font(app)
    service = make_service(tmp_path / "profile", "light")
    config = replace(service.load_config(), db_path=db)
    service.save_config(config)
    config.report_output_dir.mkdir(exist_ok=True)
    old = config.report_output_dir / "旧巡检" / "index.html"
    good = config.report_output_dir / "当次巡检" / "index.html"
    good.parent.mkdir()
    good.write_text("offline report", encoding="utf-8")
    with closing(connect(db)) as conn, conn:
        for run_id, archive, artifact in (("old-a", a, old), ("new-b", b, good),
                                          ("replacement", a, old.with_name("other.html"))):
            insert_report(conn, run_id, CUSTOMER_ID, SITE_ID, archive, str(artifact),
                          report_type="html_package")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.resize(1707, 960)
    window.show()
    try:
        wait_for_refresh(window, app)
        window._select_workbench_environment(group.representative_id, group_key=group.key)
        wait_for_refresh(window, app)
        yield window, app, db, config.report_output_dir, a
    finally:
        window._begin_exit()
        wait_for_exit(window, app)


def _select_report(window, run_id):
    row = next(index for index in range(window.report_list.rowCount())
               if window._report_items[window.report_list.item(index, 0).data(Qt.UserRole)].run_id == run_id)
    window.report_list.setCurrentCell(row, 0)
    assert window._selected_report_item().run_id == run_id


@pytest.mark.parametrize("entry", ["history_compare", "report_center"])
def test_report_regeneration_runs_once_and_refreshes_both_views(report_window, monkeypatch, entry):
    from PySide6.QtWidgets import QPushButton

    window, app, db, output, archive = report_window
    calls = []
    entered = threading.Event()
    release = threading.Event()
    new_report = output / "重新生成的巡检报告" / "index.html"
    gui_thread = threading.get_ident()

    def regenerate(run_id, formats=None):
        calls.append((run_id, formats, threading.get_ident()))
        entered.set()
        assert release.wait(8)
        new_report.parent.mkdir()
        new_report.write_text("offline regenerated report", encoding="utf-8")
        with closing(connect(db)) as conn, conn:
            insert_report(conn, run_id, CUSTOMER_ID, SITE_ID, archive, str(new_report),
                          report_type="html_package")
        return {"html_package": new_report}

    monkeypatch.setattr(window.service, "regenerate_run_reports", regenerate, raising=False)
    opened = []
    monkeypatch.setattr(window, "_open_path_safe", opened.append)
    window.go_to_module("history_compare")
    wait_for_refresh(window, app)
    settle_qt(app)
    assert window._history_comparison.baseline_run_id == "old-a"
    history_button = window._nov_history_report_buttons["baseline_run_id"]
    assert history_button.isVisible() and history_button.isEnabled()
    if entry == "history_compare":
        _capture(window, app, "UF-03-历史对比.png")
    window.go_to_module("report_center")
    _wait(app, lambda: window._report_scan_worker is None)
    _select_report(window, "old-a")
    row = window.report_list.currentRow()
    report_button = window.report_list.cellWidget(row, 4).findChild(QPushButton)
    assert report_button.text() == "重新生成"
    assert report_button.isVisible() and report_button.isEnabled()
    assert window._nov_report_scroll.isHidden()
    window._v5_toggle_report_details()
    assert window._nov_report_regeneration_notice.isVisible()
    assert "文件已不在原位置" in window._nov_report_regeneration_notice.text()
    window._v5_toggle_report_details()
    assert window._nov_report_scroll.isHidden()
    assert "replacement" not in {item.run_id for item in window._report_items}
    if entry == "report_center":
        _capture(window, app, "UF-03-报告中心.png")
    else:
        window.go_to_module("history_compare")
    chosen = history_button if entry == "history_compare" else report_button
    try:
        QTest.mouseClick(chosen, Qt.LeftButton)
        _wait(app, entered.is_set)
        assert not history_button.isEnabled() and not window._nov_regenerate_report_button.isEnabled()
        QTest.mouseClick(chosen, Qt.LeftButton)
        assert len(calls) == 1
        assert calls[0][:2] == ("old-a", None) and calls[0][2] != gui_thread
    finally:
        release.set()
    _wait(app, lambda: window._report_regeneration.active is None)
    wait_for_refresh(window, app)
    assert window.history_baseline_report.isEnabled()
    assert "已重新生成到 " + str(output) in window._nov_history_file_notice.text()
    window.history_baseline_report.click()
    assert opened == [new_report]
    window.go_to_module("report_center")
    _wait(app, lambda: window._report_scan_worker is None)
    _select_report(window, "old-a")
    assert window._selected_report_item().report_path == new_report
    opener = window.report_list.cellWidget(window.report_list.currentRow(), 4).findChild(QPushButton)
    assert opener.isVisible() and opener.isEnabled() and opener.text() == "打开"
    [open_html] = (action for action in opener.menu().actions() if action.text() == "打开 HTML")
    open_html.trigger()
    assert opened == [new_report, new_report]
    if window._nov_report_scroll.isHidden():
        window._v5_toggle_report_details()
    assert window._nov_report_regeneration_notice.isVisible()
    assert window._nov_report_regeneration_notice.text() == "已重新生成到 " + str(output)
    if entry == "report_center":
        _capture(window, app, "UF-03-生成成功.png")


@pytest.mark.parametrize("error, expected", [
    (ReportRegenerationUnavailable("本次巡检缺少已保存的采集快照，无法重新生成。"),
     "本次巡检缺少已保存的采集快照，无法重新生成。"),
    (OSError("internal renderer path"), "报告重新生成失败，请稍后重试。"),
])
def test_report_errors_keep_retry_and_explain_reason(report_window, monkeypatch, caplog, error, expected):
    window, app, _, _, _ = report_window

    def regenerate(run_id, formats=None):
        raise error

    monkeypatch.setattr(window.service, "regenerate_run_reports", regenerate, raising=False)
    window.go_to_module("report_center")
    _wait(app, lambda: window._report_scan_worker is None)
    _select_report(window, "old-a")
    button = window._nov_regenerate_report_button
    button.click()
    _wait(app, lambda: window._report_regeneration.active is None)
    assert window._nov_report_regeneration_notice.text() == expected
    assert button.isVisible() and button.isEnabled()
    assert not window.open_selected_report_button.isEnabled()
    if isinstance(error, OSError):
        assert "Report regeneration failed" in caplog.text


def test_missing_report_stays_hidden_after_removal(report_window):
    window, app, db, _, _ = report_window
    window.go_to_module("report_center")
    _wait(app, lambda: window._report_scan_worker is None)
    _select_report(window, "old-a")
    missing = window._selected_report_item()
    assert window.service.remove_report_center_item(db, missing)

    window._refresh_all_data()
    wait_for_refresh(window, app)
    assert "old-a" not in {item.run_id for item in window._report_items}



def test_archive_dialog_filter_dies_with_its_native_dialog(point_window, qt_application_lifetime):
    window = point_window
    app = qt_application_lifetime
    editor = window.environment_editor_dialog
    history = window.environment_history_dialog
    history.show()
    editor.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    assert not isValid(editor)
    window.hide()
    app.processEvents()
    assert history.isHidden()


def test_safe_close_waits_for_the_running_catalog_reader(point_window, qt_application_lifetime, monkeypatch):
    window = point_window
    app = qt_application_lifetime
    entered = threading.Event()
    release = threading.Event()
    read_status = window.service.upgrade_compat_data_status

    def blocked_status(*args, **kwargs):
        entered.set()
        assert release.wait(8)
        return read_status(*args, **kwargs)

    monkeypatch.setattr(window.service, "upgrade_compat_data_status", blocked_status)
    window.go_to_module("upgrade_compat")
    try:
        _wait(app, entered.is_set)
        window._begin_exit()
        assert not window._exit_ready
        assert window.isVisible() and window._upgrade_status_worker.isRunning()
    finally:
        release.set()
    wait_for_exit(window, app)
    assert not window.isVisible() and window._upgrade_status_worker is None
