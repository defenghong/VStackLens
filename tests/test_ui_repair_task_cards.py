from types import SimpleNamespace

from PySide6.QtWidgets import QApplication, QPushButton

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service, settle_qt
from vstacklens.desktop.app import MainWindow


def test_failure_only_exposes_next_steps_and_keeps_full_copy(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / "isolated")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    try:
        window._plan_timer.stop()
        window.show()
        wait_for_refresh(window, qt_application_lifetime)
        window._open_standard_inspection()
        window._display_connection_failure({
            "category": "timeout", "message": "连接超时。", "suggested_actions": ["确认端口。"],
            "address": "example.invalid", "port_number": 443,
        })
        window.open_report_button.setEnabled(False)
        window._nov_standard_completed(SimpleNamespace(stage="connection_failed", state="failed"))
        settle_qt(qt_application_lifetime)
        assert window._nov_banner.message.text() == "连接超时。"
        assert not window._nov_result_card.isVisible() and not window._nov_logs_fold.isVisible()
        assert not window._nov_retry.isVisible()
        assert not window._nov_diagnostic_open.isEnabled()
        buttons = {b.text(): b for b in window._nov_next_step.findChildren(QPushButton)}
        assert set(buttons) == {"修改连接资料", "打开连接诊断报告", "复制诊断信息"}
        buttons["复制诊断信息"].click()
        assert "确认端口" in QApplication.clipboard().text()
        buttons["修改连接资料"].click()
        assert window._nov_standard_states.currentIndex() == 0
        window._nov_standard_completed(SimpleNamespace(stage="success", state="completed"))
        assert not window._nov_result_card.isHidden() and not window._nov_retry.isHidden()
    finally:
        window._begin_exit()
        wait_for_exit(window, qt_application_lifetime)


def test_upgrade_credentials_share_a_row_and_idle_results_fit_one_row(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / "isolated")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    try:
        window._plan_timer.stop()
        window.resize(1707, 960)
        window.show()
        wait_for_refresh(window, qt_application_lifetime)
        window.go_to_module("upgrade_compat")
        settle_qt(qt_application_lifetime)
        user, password = window.upgrade_username_input, window.upgrade_password_input
        assert user.isVisible() and password.isVisible()
        assert user.mapToGlobal(user.rect().topLeft()).y() == password.mapToGlobal(password.rect().topLeft()).y()
        assert user.mapToGlobal(user.rect().topRight()).x() < password.mapToGlobal(password.rect().topLeft()).x()
        table = window._nov_upgrade_table
        assert table.rowCount() == 1 and table.item(0, 0).text() == "等待检查"
        assert table.height() <= table.horizontalHeader().sizeHint().height() + table.rowHeight(0) + 2
        assert window._nov_upgrade_config.height() < window._nov_upgrade_input_scroll.viewport().height()
        index = window.upgrade_collection_combo.findData("support_bundle")
        window.upgrade_collection_combo.setCurrentIndex(index)
        assert not window._nov_upgrade_credentials.isVisible()
        assert window.upgrade_bundle_input.isVisible()
    finally:
        window._begin_exit()
        wait_for_exit(window, qt_application_lifetime)
