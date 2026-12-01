"""Offline contracts for the v5 workspace and report actions."""
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QListWidget, QPushButton

from test_desktop_theme_switch import sample_dashboard, settle_qt
from test_ui_point_special_history import point_window
from vstacklens.application.inspection_service import ReportCenterItem
from vstacklens.desktop.inspection_v5 import RecentInspection, parse_stage


def test_picker_and_task_shortcuts_keep_current_environment(point_window):
    w = point_window
    for number in range(6):
        w.service.save_environment_archive(w._db_path(), name=f"离线环境{number}",
                                           address=f"ui-v5-{number}.invalid", customer_name="离线客户")
    from qt_refresh_utils import wait_for_refresh
    w._refresh_all_data()
    wait_for_refresh(w)
    assert sum(a.isCheckable() for a in w.environment_picker.menu().actions()) == 6
    [a for a in w.environment_picker.menu().actions() if a.isCheckable()][-1].trigger()
    wait_for_refresh(w)
    env = w._environment_id
    assert env and any(action.isChecked() for action in w.environment_picker.menu().actions())
    w.go_to_module("inspection_center")
    for index, page in ((2, 2), (3, 3), (4, 6)):
        w._v5_shortcuts[index].click()
        assert w.inspection_pages.currentIndex() == page and w._v5_back.isVisible()
        w._v5_back.click()
        assert w.inspection_pages.currentIndex() == 1 and w._v5_deck.isVisible()
    assert w._environment_id == env
    assert all(card.result.text() == "—" for card in w._v5_type_cards)


def test_stage_counters_and_trend_handle_missing_history(point_window):
    assert parse_stage("vcenter.building_host_objects:7/7") == ("building_host_objects", (7, 7))
    assert parse_stage("collecting_vsan:unknown") == ("collecting_vsan", None)
    widget = RecentInspection(point_window)
    point = {"timestamp": "2026-12-01T12:00:00+08:00", "problem_count": 3,
             "risk_counts": {"P1": 0, "P2": 2, "P3": 1}}
    widget.refresh([], {"trends": [point]})
    assert widget.trend.isHidden()
    widget.refresh([], {"trends": [dict(point, early=True), point]})
    assert widget.trend.isHidden()
    widget.refresh([], {"trends": [point, dict(point, timestamp="2026-12-02T12:00:00+08:00")]})
    assert not widget.trend.isHidden()
    widget.deleteLater()


def test_home_storage_fallback_and_level_filter(point_window):
    w = point_window
    root = w.home_page
    model = {"kpis": [{"key": "Datastore", "value": 73, "unit": "%"}]}
    root._fill_v5_kpis(model)
    assert root.kpis.cells["Datastore"].heading.text() == "存储"
    model["clusters"] = [{"vsan_enabled": True}]
    root._fill_v5_kpis(model)
    assert root.kpis.cells["Datastore"].heading.text() == "vSAN"
    assert root.kpis.cells["Datastore"].value.text() == "—"
    demo = sample_dashboard()
    w._home_data = {"has_data": True, "run_id": demo.run_id, "caliber": demo.customer_caliber}
    w.go_to_module("risk_center")
    w._modern_risk_populate()
    w._v5_risk_filters["P2"].click()
    assert w.risk_level_filter.currentText() == "P2"
    assert w.risk_list.rowCount() == 1


def test_report_formats_and_missing_state_visible_in_single_table(point_window, tmp_path, monkeypatch):
    w = point_window
    w.go_to_module("report_center")
    def item(run, file, status):
        return ReportCenterItem(run, file, tmp_path, None, run, "离线样例", "实验室",
                                "2026-12-01T16:00:00+08:00", None, {}, {}, [], "", status,
                                "标准巡检", str(file or tmp_path))
    file = tmp_path / "index.html"
    file.write_text("offline", encoding="utf-8")
    w._desktop_report_formats["可打开"] = {"HTML": file}
    w._populate_reports([item("可打开", file, "可查看"), item("旧文件", None, "文件缺失")])
    assert w.report_list.item(0, 3).text() == "HTML"
    assert w.report_list.item(1, 3).text() == "文件已移动"
    opener = w.report_list.cellWidget(0, 4).findChild(QPushButton)
    regenerate = w.report_list.cellWidget(1, 4).findChild(QPushButton)
    assert regenerate.text() == "重新生成"
    assert opener.width() == regenerate.width() and opener.height() == regenerate.height()
    opened = []
    monkeypatch.setattr(w, "_open_path_safe", opened.append)
    opener.menu().actions()[0].trigger()
    assert opened == [file]


def test_recent_results_keep_full_badge_and_normalize_early_runs(point_window):
    from types import SimpleNamespace

    from vstacklens.desktop.inspection_v5 import recent_tasks

    w = point_window
    stamp = "2026-12-01T08:20:00+08:00"
    scope = "很长的离线环境名称" * 8
    w._nov_history_rows = [
        SimpleNamespace(run_id="complete", updated_at=stamp, environment_display_name=scope,
                        run_status="success", customer_caliber={"state": "complete", "problem_count": 117,
                                                                "health": {"label": "关注"}}),
        SimpleNamespace(run_id="legacy", updated_at="2026-10-06T09:00:00+08:00",
                        run_status="success", health_status="旧口径",
                        customer_caliber={"state": "legacy", "problem_count": 1}),
    ]
    w.go_to_module("inspection_center")
    rows = recent_tasks(w)
    widget = w._v5_recent
    widget.refresh(rows, {})
    settle_qt()
    assert rows[1]["status"] == "早期巡检 · 1 类"
    assert widget.table.item(0, 2).toolTip() == scope
    label = widget.table.cellWidget(0, 3).findChild(QLabel)
    assert label.text() == "关注 · 117 类"
    assert label.width() >= label.sizeHint().width()


def test_settings_categories_keep_keyboard_navigation_and_top_alignment(point_window):
    from PySide6.QtCore import QPoint
    from PySide6.QtTest import QTest

    w = point_window
    w.go_to_module("settings")
    nav = w._nov_settings_page.findChild(QListWidget, "settingsCategories")
    nav.setFocus()
    QTest.keyClick(nav, Qt.Key_End)
    settle_qt()
    assert nav.currentItem().text() == "关闭窗口"
    assert w._nov_settings_stack.currentIndex() == nav.currentRow()
    card = w._nov_settings_stack.currentWidget().widget().layout().itemAt(0).widget()
    assert abs(nav.mapTo(w, QPoint()).y() - card.mapTo(w, QPoint()).y()) <= 1
    QTest.keyClick(nav, Qt.Key_Up)
    assert nav.currentItem().text() == "隐私"
    assert w._nov_settings_stack.currentIndex() == nav.currentRow()
