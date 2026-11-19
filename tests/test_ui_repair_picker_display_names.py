from PySide6.QtCore import Qt

from qt_refresh_utils import wait_for_refresh, wait_for_exit
from test_desktop_async_refresh import pump
from test_desktop_theme_switch import make_service
from vstacklens.desktop.app import MainWindow


def test_archive_rename_updates_all_pickers_and_keeps_real_selection(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / "profile", "light")
    db = service.load_config().db_path
    first_address = "a.example.invalid"
    other_address = "b.example.invalid"
    first = service.save_environment_archive(db, name=first_address, address=first_address, customer_name="甲")
    other = service.save_environment_archive(db, name="生产", address=other_address, customer_name="乙")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    app = qt_application_lifetime
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, app)
        window._select_workbench_environment(first)
        wait_for_refresh(window, app)
        pump(app, lambda: window.deep_environment.currentData() == first)
        assert window.environment_tab_buttons[first].toolTip() == first_address
        assert window.inspection_environment_combo.currentText() == first_address
        assert window.deep_environment.currentText() == first_address
        window.deep_password.setText("fixture-session-field")

        service.save_environment_archive(
            db, environment_id=first, name="生产", address=first_address, customer_name="甲",
        )
        window._refresh_all_data()
        wait_for_refresh(window, app)
        first_title = f"生产（{first_address}）"
        other_title = f"生产（{other_address}）"
        for combo in (window.inspection_environment_combo, window.deep_environment):
            assert combo.currentData() == first
            assert combo.currentText() == first_title
            assert combo.itemText(combo.findData(other)) == other_title
            assert combo.itemData(combo.findData(first), Qt.ToolTipRole) == first_title
        assert window.environment_tab_buttons[first].isChecked()
        assert window.environment_tab_buttons[first].toolTip() == first_title
        assert window.environment_tab_buttons[other].toolTip() == other_title
        assert window._nov_running_name.text() == first_title
        assert "虚拟化巡检-生产-" in window.report_title_input.text()
        assert first_address not in window.report_title_input.text()
        assert window.deep_password.text() == "fixture-session-field"
    finally:
        window._begin_exit()
        wait_for_exit(window, app)
