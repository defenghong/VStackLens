"""Normal refresh and page/selection callbacks must not query SQLite on Qt's thread."""
import sqlite3
import threading
import traceback

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication
from test_desktop_async_refresh import desktop  # noqa: F401 - shared Qt fixture
from test_product_desktop import product_window  # noqa: F401 - synthetic product data fixture


def test_refresh_navigation_and_selection_do_not_query_database_on_gui_thread(tmp_path, monkeypatch, qt_application_lifetime):
    from vstacklens.application import DesktopInspectionConfig, InspectionService
    from vstacklens.desktop.app import MainWindow
    from test_desktop_async_refresh import pump
    from test_m1_end_to_end import FIXTURES, ROOT, run_fixture

    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path / 'roaming'))
    db = tmp_path / 'desktop.db'
    run_fixture(db, FIXTURES / 'inventory_fail.json', tmp_path / 'first.html')
    run_fixture(db, FIXTURES / 'inventory_fail.json', tmp_path / 'second.html')
    service = InspectionService(config_path=tmp_path / 'config.json')
    service.save_config(DesktopInspectionConfig(db_path=db, report_output_dir=tmp_path/'reports',
                                               rulepack_path=ROOT/'rulepacks'/'builtin-vsphere-v1'))
    monkeypatch.setattr(MainWindow, '_refresh_upgrade_hcl_status', lambda self: None)
    gui_thread = threading.get_ident()
    original = sqlite3.connect
    violations = []
    def observed_connect(*args, **kwargs):
        if threading.get_ident() == gui_thread:
            violations.append(''.join(traceback.format_stack(limit=8)))
        return original(*args, **kwargs)

    window = None
    try:
        with monkeypatch.context() as guard:
            guard.setattr(sqlite3, 'connect', observed_connect)
            window = MainWindow(service=service)
            window._plan_timer.stop()
            window.show()
            app = QApplication.instance()
            pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None, timeout=40)
            for item in window.module_descriptors:
                window.go_to_module(item.module_id)
                if item.module_id == 'risk_center' and window.risk_list.rowCount():
                    window.risk_list.setCurrentCell(0, 1)
                if item.module_id == 'report_center' and window.report_list.rowCount():
                    window.report_list.setCurrentCell(0, 0)
                if item.module_id == 'vcenter_management' and window.environment_table.rowCount():
                    window.environment_table.setCurrentCell(0, 0)
                app.processEvents()
            window.go_to_module('inspection_center')
            for index in range(window.inspection_pages.count()):
                window.inspection_pages.setCurrentIndex(index)
                app.processEvents()
            assert not violations, '\n'.join(violations)
    finally:
        if window is not None:
            window._begin_exit()
            pump(qt_application_lifetime, lambda: window._exit_ready, timeout=20)


def test_exit_waits_for_background_cache_writer(desktop, tmp_path, monkeypatch):
    from test_desktop_async_refresh import dashboard, pump
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None)
    started, finish = threading.Event(), threading.Event()
    class PipeEnd:
        def close(self): pass
        def send(self, value):
            if value is not None:
                started.set()
                assert finish.wait(5)
    class Process:
        pid = 1
        def start(self): pass
        def is_alive(self): return True
        def join(self): pass
    class Context:
        def Pipe(self, duplex): return PipeEnd(), PipeEnd()
        def Process(self, **_kwargs): return Process()
    monkeypatch.setattr('multiprocessing.get_context', lambda *_args: Context())
    window._queue_caliber_cache_writes([(tmp_path/'fixture.db', 'run', ('v', 'p', 'r'), 'fingerprint', '{}')])
    try:
        pump(app, started.is_set)
        window._begin_exit()
        assert not window._exit_ready
        finish.set()
        pump(app, lambda: window._exit_ready, timeout=10)
        assert window._caliber_write_worker is None
    finally:
        finish.set()


def test_cache_writer_real_child_process_publishes_a_valid_result(tmp_path, monkeypatch, qt_application_lifetime):
    from vstacklens.application.caliber_cache import read_disk_cache
    from vstacklens.desktop.data_refresh import DesktopCaliberCacheWorker
    from test_desktop_async_refresh import pump
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    db = tmp_path / 'isolated.db'
    version = ('version', 'projection', 'rules')
    worker = DesktopCaliberCacheWorker([(db, 'run-a', version, 'fingerprint', '{"value":"证据"}')])
    worker.start()
    try:
        pump(qt_application_lifetime, lambda: worker.isFinished(), timeout=20)
        assert worker.wait(1000)
        assert read_disk_cache(db, 'run-a', version, 'fingerprint') == {'value': '证据'}
    finally:
        if worker.isRunning():
            worker.request_cancel()
            worker.wait(20000)


def test_product_result_switches_use_background_snapshots(product_window, tmp_path, monkeypatch):
    from product_result_ui_helpers import settle
    from test_product_desktop import saved_module
    from qt_refresh_utils import wait_for_refresh
    from vstacklens.products import store
    window, db, ids = product_window
    window._plan_timer.stop()  # The pre-existing scheduler timer is audited separately.
    assert "product_result_table" not in window.__dict__
    saved_module(db, ids['a'], 'guard-product-run')
    report = tmp_path/'product-index.html'
    report.write_text('offline report', encoding='utf-8')
    store.save_report(db, 'guard-product-run', 'html', str(report), 'success')
    gui_thread = threading.get_ident()
    original = sqlite3.connect
    violations = []
    def observed_connect(*args, **kwargs):
        if threading.get_ident() == gui_thread:
            violations.append(''.join(traceback.format_stack(limit=8)))
        return original(*args, **kwargs)
    with monkeypatch.context() as guard:
        guard.setattr(sqlite3, 'connect', observed_connect)
        window._show_product_results(target_id=ids['a'])
        wait_for_refresh(window)
        # The refresh signal may precede the layout/show events for the newly attached detail.
        settle()
        assert window._nov_asset_scroll.viewport().width() > 0
        assert window._asset_product_history.currentData() == "guard-product-run"
        assert window._product_evidence_panel.isVisible()
        assert window._product_evidence_panel.table.rowCount() == 1
        window._product_evidence_panel.table.setCurrentCell(0, 0)
        assert "product_result_table" not in window.__dict__
        window.go_to_module('vcenter_management')
        for row in range(window.environment_table.rowCount()):
            if window.environment_table.item(row, 0).data(Qt.UserRole) == ids['a']:
                window.environment_table.setCurrentCell(row, 0)
                break
        window.go_to_module('report_center')
        QApplication.instance().processEvents()
        assert "product_result_table" not in window.__dict__
        window._populate_product_result_targets()
        assert window.product_result_table.rowCount() == 1
        assert window.product_result_run.currentData() == "guard-product-run"
        assert not window._product_result_row_sizer._timer.isActive()
        assert not violations, "\n".join(violations)
