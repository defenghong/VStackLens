"""The first dashboard preview must be scoped, cancellable, and explicit."""
import threading
from types import SimpleNamespace

from test_desktop_async_refresh import dashboard, desktop, pump  # noqa: F401


def test_dashboard_preview_precedes_history_and_marks_trend_loading(desktop):
    create, release, app = desktop
    full_started = threading.Event()

    def read(_db, *, environment_id=None, cancel_requested=None, include_trend=True,
             include_history_caliber=True):
        if not include_trend:
            return dashboard('preview')
        full_started.set()
        assert release.wait(5)
        return dashboard('full')

    window = create(read)
    pump(app, full_started.is_set)
    pump(app, lambda: window._overview is not None and window._overview.run_id == 'preview')
    assert 'preview' in window.current_object_label.text()
    assert '尚无巡检记录' not in window.current_object_label.text()
    assert '正在计算' in window.trend_fold.toggle.text()
    assert window.trend_chart.isHidden()
    release.set()
    pump(app, lambda: window._overview is not None and window._overview.run_id == 'full')
    assert '正在计算' not in window.trend_fold.toggle.text()


def test_report_rescan_does_not_reload_dashboard(desktop):
    create, release, app = desktop
    release.set()
    calls = []

    def read(_db, *, environment_id=None, cancel_requested=None):
        calls.append('dashboard')
        return dashboard('global')

    window = create(read)
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    before = len(calls)
    scanned = []
    window._data_refresh_service.list_report_packages = lambda *args, **kwargs: (scanned.append(True), [])[1]
    window.go_to_module('report_center')
    pump(app, lambda: bool(scanned) and window._report_scan_worker is None)
    assert len(calls) == before


def test_resize_events_are_coalesced_and_plan_columns_only_resize_on_plan_page(desktop, monkeypatch):
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    calls = []
    monkeypatch.setattr(window, '_resize_standard_columns', lambda: calls.append('standard'))
    monkeypatch.setattr(window, '_resize_plan_columns', lambda: calls.append('plan'))
    for i in range(20):
        window.resize(1000 + i, 700 + i)
    pump(app, lambda: 'standard' in calls)
    assert window.updatesEnabled()
    assert calls.count('standard') == 1
    assert 'plan' not in calls
    calls.clear()
    window.go_to_module('inspection_center')
    window.inspection_pages.setCurrentIndex(3)
    window._queue_resize_layout()
    pump(app, lambda: 'plan' in calls)
    assert calls.count('plan') == 1


def test_completed_summary_does_not_rebuild_history_on_gui_thread(desktop, monkeypatch):
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    monkeypatch.setattr(window.service, 'get_dashboard_data', lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError('unexpected history rebuild')))
    result = SimpleNamespace(run_id='run-offline', finished_at='2026-11-01T10:00:00+00:00',
        customer_caliber={'problem_count': 2, 'affected_total': 3, 'health': {'label': '关注'}})
    window._standard_presentation(result)
    assert '完成时间' in window.scope_hint.text()
    assert '2026' in window.scope_hint.text()


def test_replaced_task_status_widget_is_hidden_before_new_status(desktop, monkeypatch):
    from shiboken6 import isValid
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    monkeypatch.setattr(window.service, 'desktop_report_formats', lambda *_args: {})
    common = {'run_id': 'run-offline', 'finished_at': '2026-11-01T10:00:00+00:00',
              'updated_at': '', 'customer_name': '测试', 'vcenter': 'test'}
    previous = SimpleNamespace(**common, run_status='cancelled', connection_failed=False)
    latest = SimpleNamespace(**common, run_status='failed', connection_failed=True)
    window._populate_desktop_tasks(window.inspection_tasks_table, [previous])
    old = window.inspection_tasks_table.cellWidget(0, 3)
    window._populate_desktop_tasks(window.inspection_tasks_table, [latest])
    assert not isValid(old) or old.isHidden()
    assert window.inspection_tasks_table.item(0, 3).text() == ''
    assert window.inspection_tasks_table.cellWidget(0, 3).text() == '连接失败'


def test_dashboard_connection_failure_restyles_old_success_badge(desktop):
    from PySide6.QtGui import QColor, QPalette
    from vstacklens.desktop import theme
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    theme.apply_application_theme(app, 'light')
    data = dashboard('global')
    data.run_status = 'success'
    window._populate_dashboard(data)
    assert window.dashboard_task_state.palette().color(QPalette.WindowText) == QColor(theme.COLORS['success'])
    data.latest_environment_connection_failed = True
    window._populate_dashboard(data)
    assert window.dashboard_task_state.text() == '连接失败'
    assert window.dashboard_task_state.palette().color(QPalette.WindowText) == QColor(theme.COLORS['danger'])


def test_dashboard_labels_connection_diagnostic_as_diagnostic(desktop, monkeypatch, tmp_path):
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    window._desktop_report_formats['failed-run'] = {'HTML': tmp_path / 'index.html'}
    item = SimpleNamespace(run_id='failed-run', finished_at='', updated_at='',
        customer_name='测试', vcenter='test', run_status='failed', connection_failed=True)
    window._populate_desktop_tasks(window.dashboard_reports_table, [item], reports_only=True)
    assert window.dashboard_reports_table.item(0, 1).text() == '连接诊断'
    assert window.dashboard_reports_table.cellWidget(0, 4).text() == '查看诊断'
