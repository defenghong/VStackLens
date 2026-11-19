"""The explicit connection test never creates tasks or persists credentials."""
import hashlib
import socket
import ssl
import threading
from types import SimpleNamespace

import pytest
from pyVmomi import vim

from test_desktop_async_refresh import dashboard, desktop, pump  # noqa: F401


@pytest.mark.parametrize(('failure', 'category'), [
    (None, 'success'),
    (ssl.SSLError('TLS handshake failed'), 'tls_handshake_failed'),
    (ConnectionRefusedError('connection refused'), 'port_unreachable'),
    (socket.gaierror(socket.EAI_NONAME, 'getaddrinfo failed'), 'dns_failure'),
    (vim.fault.InvalidLogin(), 'invalid_login'),
    (vim.fault.NoPermission(), 'permission_denied'),
    (RuntimeError('SDK unavailable'), 'sdk_unavailable'),
    (RuntimeError('unexpected failure'), 'other'),
])
def test_connection_test_does_not_write_or_block(desktop, tmp_path, monkeypatch, caplog, failure, category):
    from vstacklens.application.connection_probe import ProbeResult
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    started, finish = threading.Event(), threading.Event()
    calls = []

    class FakeCollector:
        def __init__(self, host, username, password, port, ssl_verify):
            calls.append((host, port, ssl_verify, threading.get_ident()))
        def precheck(self):
            started.set()
            assert finish.wait(5)
            if failure is not None:
                raise failure

    monkeypatch.setattr('vstacklens.collection.pyvmomi_collector.PyVmomiCollector', FakeCollector)
    monkeypatch.setattr('vstacklens.application.connection_probe.socket_probe', lambda *_args: ProbeResult('failed', '本地测试端口'))
    config_path = window.service.config_path
    config_before = hashlib.sha256(config_path.read_bytes()).hexdigest()
    db_path = tmp_path / 'isolated.db'
    db_before = hashlib.sha256(db_path.read_bytes()).hexdigest() if db_path.exists() else None
    window.vcenter_input.setText('192.0.2.7')
    window.username_input.setText('fixture-user')
    window.password_input.setText('fixture-password-9ab')
    window.result_summary.setPlainText('旧诊断不应混入本次测试')
    try:
        window._start_connection_test()
        pump(app, started.is_set)
        assert not window.connection_test_button.isEnabled()
        assert '正在测试' in window.connection_test_button.text()
        assert '旧诊断' not in window.result_summary.toPlainText()
        assert calls[0][2] is False and calls[0][3] != threading.get_ident()
        finish.set()
        pump(app, lambda: window._connection_test_worker is None, timeout=8)
        if failure is None:
            assert window.stage_label.text() == '连接测试成功'
            assert '连接和登录成功' in window.status_label.text()
        else:
            assert window.stage_label.text() == '无法连接 vCenter'
            assert '建议：' in window.status_label.text()
            assert window.copy_diagnostic_button.isEnabled()
            window._copy_connection_diagnostic()
            assert 'fixture-password-9ab' not in app.clipboard().text()
            assert category in caplog.text
        assert hashlib.sha256(config_path.read_bytes()).hexdigest() == config_before
        assert (hashlib.sha256(db_path.read_bytes()).hexdigest() if db_path.exists() else None) == db_before
        assert 'fixture-password-9ab' not in caplog.text
        assert not list((tmp_path / 'reports').rglob('*')) if (tmp_path / 'reports').exists() else True
    finally:
        finish.set()


def test_batch_and_plan_show_reason_and_open_complete_details(desktop, tmp_path, monkeypatch):
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    reason = '连接 vCenter 超时或 API 端口不可达。\n建议：检查网络。\n技术详情：connection refused'
    item = {'target': {'customer_name': '客户', 'name': '隔离环境'}, 'state': 'failed',
            'collection_state': 'failed', 'analysis_state': 'unavailable', 'delivery_state': 'partial',
            'reason': reason, 'run_id': ''}
    snapshot = {'items': [item], 'percent': 100, 'state': 'failed', 'total': 1, 'db_path': str(window._db_path()),
                'counts': {'completed': 0, 'partial_failed': 0, 'failed': 1, 'cancelled': 0, 'interrupted': 0}}
    details = []
    monkeypatch.setattr(window, '_show_diagnostic_detail', details.append)
    window._batch_progress_changed(snapshot)
    assert window.batch_results.item(0, 5).text() == reason.splitlines()[0]
    assert '技术详情' in window.batch_results.item(0, 5).toolTip()
    window._show_batch_result_detail(0)
    assert details[-1] == reason

    manager = SimpleNamespace(store=SimpleNamespace(occurrences=lambda _sid: [{'batch_id': 'batch-1'}]),
                              batch=SimpleNamespace(store=SimpleNamespace(snapshot=lambda _bid: snapshot)))
    monkeypatch.setattr(window, '_selected_plan_id', lambda: 'plan-1')
    monkeypatch.setattr(window, '_plan_service', lambda: manager)
    window._view_plan_result()
    assert window.plan_results.item(0, 5).text() == reason.splitlines()[0]
    assert '技术详情' in window.plan_results.item(0, 5).toolTip()
    window._show_plan_result_detail(0)
    assert details[-1] == reason


def test_dynamic_errors_and_full_task_tooltips_hide_rule_ids(desktop, monkeypatch):
    from PySide6.QtWidgets import QLabel, QMessageBox
    from vstacklens.application import InspectionProgress

    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    dialogs = []
    monkeypatch.setattr(QMessageBox, 'warning', lambda _parent, _title, text, *_args: dialogs.append(text))
    monkeypatch.setattr(window, '_refresh_all_data', lambda: None)
    source = '采集失败 VSL-CL-001：连接超时'
    window._inspection_failed(source)
    assert 'VSL-CL-001' not in window.result_summary.toPlainText()
    assert dialogs and 'VSL-CL-001' not in dialogs[-1] and '连接超时' in dialogs[-1]
    window._inspection_progress(InspectionProgress(message='继续核查', error=source))
    assert 'VSL-CL-001' not in window.result_summary.toPlainText()
    diagnostic = {'category': 'other', 'message': source,
                  'suggested_actions': ['检查 VSL-HOST-002'], 'address': '127.0.0.1', 'port': 443}
    window._display_connection_failure(diagnostic)
    assert 'VSL-' not in window.status_label.text()
    assert 'VSL-' not in window._last_connection_diagnostic
    assert diagnostic['message'] == source
    window._task_numbers['run_fixture'] = '任务 1'
    label = QLabel('run_fixture VSL-CL-001', window)
    window._localize_visible_text()
    assert 'VSL-' not in label.text() and 'VSL-' not in label.toolTip()
    assert 'run_fixture' in label.toolTip()


def test_batch_and_plan_diagnostics_hide_rule_ids_without_changing_source(desktop, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QDialog, QTextEdit

    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    reason = '连接失败 VSL-CL-001\n技术详情：VSL-HOST-002 超时'
    item = {'target': {'customer_name': '客户', 'name': '隔离环境'}, 'state': 'failed',
            'collection_state': 'failed', 'analysis_state': 'unavailable', 'delivery_state': 'partial',
            'reason': reason, 'run_id': ''}
    snapshot = {'items': [item], 'percent': 100, 'state': 'failed', 'total': 1, 'db_path': str(window._db_path()),
                'counts': {'completed': 0, 'partial_failed': 0, 'failed': 1, 'cancelled': 0, 'interrupted': 0}}
    captured = []
    monkeypatch.setattr(QDialog, 'exec', lambda dialog: captured.append(dialog.findChild(QTextEdit).toPlainText()) or 0)
    window._batch_progress_changed(snapshot)
    assert 'VSL-' not in window.batch_results.item(0, 5).text()
    assert 'VSL-' not in window.batch_results.item(0, 5).toolTip()
    window._show_batch_result_detail(0)
    assert captured and 'VSL-' not in captured[-1] and '超时' in captured[-1]
    manager = SimpleNamespace(store=SimpleNamespace(occurrences=lambda _sid: [{'batch_id': 'batch-1'}]),
                              batch=SimpleNamespace(store=SimpleNamespace(snapshot=lambda _bid: snapshot)))
    monkeypatch.setattr(window, '_selected_plan_id', lambda: 'plan-1')
    monkeypatch.setattr(window, '_plan_service', lambda: manager)
    window._view_plan_result()
    assert 'VSL-' not in window.plan_results.item(0, 5).text()
    assert 'VSL-' not in window.plan_results.item(0, 5).toolTip()
    window._show_plan_result_detail(0)
    assert 'VSL-' not in captured[-1] and '超时' in captured[-1]
    window._batch_runtime_error(reason)
    window._plan_runtime_error(reason)
    assert 'VSL-' not in window.batch_error.text() and 'VSL-' not in window.plan_status.text()
    assert snapshot['items'][0]['reason'] == reason


def test_exit_waits_for_connection_test_to_finish(desktop, monkeypatch):
    create, release, app = desktop
    release.set()
    window = create(lambda *_args, **_kwargs: dashboard('global'))
    pump(app, lambda: window._data_refresh_last is not None and window._data_refresh_worker is None)
    started, finish = threading.Event(), threading.Event()

    class SlowCollector:
        def __init__(self, *_args, **_kwargs): pass
        def precheck(self):
            started.set()
            assert finish.wait(5)

    monkeypatch.setattr('vstacklens.collection.pyvmomi_collector.PyVmomiCollector', SlowCollector)
    window.vcenter_input.setText('192.0.2.7')
    window.username_input.setText('fixture-user')
    window.password_input.setText('fixture-password-9ab')
    try:
        window._start_connection_test()
        pump(app, started.is_set)
        window._begin_exit()
        assert not window._exit_ready
        finish.set()
        pump(app, lambda: window._exit_ready, timeout=8)
        assert window._connection_test_worker is None
    finally:
        finish.set()
