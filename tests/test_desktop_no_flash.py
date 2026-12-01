"""Keep desktop page construction and report selection free of stray windows."""
from pathlib import Path
import threading

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import QApplication, QWidget

from vstacklens.application import ReportCenterItem
from vstacklens.desktop.theme import apply_application_theme
from vstacklens.desktop.app import LoginWindow, MainWindow
from vstacklens.application.auth_service import AuthService
from test_desktop_async_refresh import dashboard, desktop, pump  # noqa: F401
from test_desktop_theme_switch import make_service


def test_no_unexpected_top_level_shows_during_desktop_navigation(desktop, tmp_path):
    create, release, app = desktop
    events = []

    class Observer(QObject):
        def eventFilter(self, watched, event):
            if event.type() == QEvent.Show and isinstance(watched, QWidget) and watched.isWindow():
                kind = watched.metaObject().className()
                flags = watched.windowFlags()
                if (kind not in ('MainWindow', 'LoginWindow', 'QMenu', 'QTipLabel')
                        and flags & Qt.Popup != Qt.Popup and flags & Qt.ToolTip != Qt.ToolTip):
                    events.append((kind, watched.objectName()))
            return False

    observer = Observer(app)
    app.installEventFilter(observer)
    try:
        release.set()
        window = create(lambda *args, **kwargs: dashboard('offline'))
        pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None)
        for module in window.module_descriptors:
            window.go_to_module(module.module_id)
            app.processEvents()
        pump(app, lambda: window._data_refresh_worker is None and not window._data_refresh_scheduled)

        report = tmp_path / 'report.html'
        report.write_text('<p>fixture</p>', encoding='utf-8')
        item = ReportCenterItem(run_id='synthetic-report', report_path=report, report_dir=tmp_path,
            payload_path=None, title='测试报告', customer_name='测试客户', site_name='测试环境',
            assessment_time='2026-01-01T00:00:00Z', score=None, risk_summary={}, asset_summary={},
            top_risks=[], history_summary='', status='success', report_type='html_package', path_hint=str(report))
        window._report_formats = lambda selected: {'HTML': Path(report)}
        window.go_to_module('report_center')
        pump(app, lambda: window._data_refresh_worker is None and not window._data_refresh_scheduled)
        window._populate_reports([item])
        window.report_list.setCurrentCell(0, 0)
        app.processEvents()
        apply_application_theme(app, 'dark')
        apply_application_theme(app, 'light')
        app.processEvents()
        assert events == []
    finally:
        app.removeEventFilter(observer)


def test_compatibility_status_waits_for_page_and_runs_off_gui_thread(tmp_path, monkeypatch, qt_application_lifetime):
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path / 'roaming'))
    service = make_service(tmp_path / 'state')
    entered = threading.Event()
    release = threading.Event()
    threads = []
    original = service.upgrade_compat_data_status

    def slow_status(*args, **kwargs):
        threads.append(threading.get_ident())
        entered.set()
        if not release.wait(5):
            raise TimeoutError('fixture did not release')
        return original(*args, **kwargs)

    service.upgrade_compat_data_status = slow_status
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    try:
        assert not entered.is_set()
        assert '正在检查' in window.upgrade_hcl_status_label.text()
        assert not window.upgrade_start_button.isEnabled()
        window.show()
        window.go_to_module('upgrade_compat')
        pump(qt_application_lifetime, entered.is_set)
        assert threads == [threads[0]] and threads[0] != threading.get_ident()
        assert window._upgrade_status_worker in window._active_workers()
        release.set()
        pump(qt_application_lifetime, lambda: window._upgrade_status_worker is None, timeout=8)
        assert '正在检查' not in window.upgrade_hcl_status_label.text()
    finally:
        release.set()
        if not window._batch_closing:
            window._begin_exit()
        pump(qt_application_lifetime, lambda: window._exit_ready, timeout=8)


def test_login_stays_visible_during_main_window_startup(tmp_path, qt_application_lifetime):
    login = LoginWindow(auth_service=AuthService(state_path=tmp_path / 'auth.json'))
    observed = []
    login.set_startup_callback(lambda: observed.append((login.isVisible(), login.login_button.isEnabled(),
                                                       login.login_button.text())))
    login.show()
    login.password_input.setText('admin')
    login._login()
    pump(qt_application_lifetime, lambda: bool(observed))
    assert observed == [(True, False, '正在进入…')]
    assert login.password_input.text() == ''
    login.accept()


def test_unchanged_theme_does_not_reapply_application_stylesheet(tmp_path, monkeypatch, qt_application_lifetime):
    app = qt_application_lifetime
    apply_application_theme(app, 'light')
    calls = []
    original = QApplication.setStyleSheet
    def record(application, style):
        calls.append(style)
        return original(application, style)
    monkeypatch.setattr(QApplication, 'setStyleSheet', record)
    login = LoginWindow(auth_service=AuthService(state_path=tmp_path / 'auth.json'))
    service = make_service(tmp_path / 'state')
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    try:
        assert calls == []
    finally:
        login.close()
        if not window._batch_closing:
            window._begin_exit()
        pump(app, lambda: window._exit_ready, timeout=8)


def test_lazy_pages_restore_settings_and_direct_control_access(tmp_path, monkeypatch, qt_application_lifetime):
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path / 'roaming'))
    service = make_service(tmp_path / 'state')
    window = MainWindow(service=service, auth_service=service.theme_test_auth)
    window._plan_timer.stop()
    try:
        assert set(window._lazy_page_factories) == {'log_analysis', 'upgrade_compat', 'license', 'vmware_operations'}
        assert 'log_customer_input' not in window.__dict__
        window._ensure_page('log_analysis')
        assert window.log_customer_input.text() == ""
        assert Path(window.log_report_dir_input.path_value()) == service.load_config().report_output_dir
        assert window.log_model_profile_combo.count() >= 1
        assert 'upgrade_compat' in window._lazy_page_factories
        # Legacy callers accessing a control cause its page to be built.
        assert window.upgrade_customer_input.text() == ""
        assert 'upgrade_compat' not in window._lazy_page_factories
        # Upgrade direct-control access above remains tested; the new about
        # page has no legacy capability-list control and uses its normal factory.
        window._ensure_page('license')
        assert window._nov_about_page is not None
        assert set(window._lazy_page_factories) == {'vmware_operations'}
        assert 'operations_page' not in window.__dict__
        window._ensure_page('vmware_operations')
        assert not window.operations_page.panels
        assert not window._lazy_page_factories
    finally:
        if not window._batch_closing:
            window._begin_exit()
        pump(qt_application_lifetime, lambda: window._exit_ready, timeout=8)
