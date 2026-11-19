from PySide6.QtWidgets import QApplication

from qt_refresh_utils import wait_for_exit, wait_for_refresh
from test_desktop_theme_switch import make_service, sample_dashboard, settle_qt
from vstacklens.desktop.app import MainWindow
from vstacklens.desktop.widgets import RiskTrendChart


def test_modern_start_refresh_resize_and_theme_do_not_construct_legacy_home(tmp_path, qt_application_lifetime):
    service = make_service(tmp_path / "profile", "light")
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    window.show()
    try:
        wait_for_refresh(window, qt_application_lifetime)
        window.resize(1165, 780)
        window.ui_theme_combo.setCurrentIndex(window.ui_theme_combo.findData("dark"))
        settle_qt(qt_application_lifetime)
        assert window._legacy_dashboard_page is None
        assert window.findChild(RiskTrendChart) is None
        assert window.home_page.empty.isVisible()
        window._populate_dashboard(sample_dashboard())
        assert window._legacy_dashboard_page is None
        assert window.dashboard_problem_total.text() == "3 类问题 · 3 个涉及对象"
        assert window._legacy_dashboard_page is not None
        legacy = window._legacy_dashboard_page
        assert window._ensure_legacy_dashboard() is legacy and legacy.isHidden()
        assert window.findChild(RiskTrendChart) is window.trend_chart
    finally:
        window._begin_exit()
        wait_for_exit(window, qt_application_lifetime)
        QApplication.instance().processEvents()
