"""Connection diagnoses must be useful and never reveal session credentials."""
import socket
import ssl
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest
from pyVmomi import vim

from vstacklens.application.connection_probe import classify_connection_failure, format_connection_diagnostic


@pytest.mark.parametrize(('error', 'category'), [
    (ssl.SSLError('TLS handshake failed'), 'tls_handshake_failed'),
    (ConnectionRefusedError('connection refused'), 'port_unreachable'),
    (socket.gaierror(socket.EAI_NONAME, 'getaddrinfo failed'), 'dns_failure'),
    (vim.fault.InvalidLogin(), 'invalid_login'),
    (vim.fault.NoPermission(), 'permission_denied'),
    (RuntimeError('SDK returned unexpected response'), 'sdk_unavailable'),
    (RuntimeError('unexpected failure'), 'other'),
])
def test_error_classification(error, category):
    result = classify_connection_failure(error, 'vc.example.invalid', 443)
    assert result['category'] == category
    assert result['message']
    assert 1 <= len(result['suggested_actions']) <= 3
    assert result['detail']


def test_diagnosis_redacts_credentials_but_keeps_long_exception():
    secret = 'fixture-password-9ab'
    error = RuntimeError('failed ' + ('x' * 5000) + ' ' + secret)
    result = classify_connection_failure(error, '127.0.0.1', secrets=(secret,))
    assert secret not in format_connection_diagnostic(result)
    assert len(result['detail']) > 5000
    timeout = classify_connection_failure(TimeoutError('timeout at source'))
    assert timeout['exception_type'] == 'TimeoutError'
    assert 'TimeoutError: timeout at source' in timeout['detail']


def test_diagnostic_redaction_preserves_wording_and_removes_secret_encodings():
    from vstacklens.application.connection_probe import redact_diagnostic_credentials
    text = 'TimeoutError: password=abc123 https://user:abc123@example.invalid token=xyz abc123'
    result = redact_diagnostic_credentials(text, 'abc123')
    assert 'TimeoutError' in result
    assert 'abc123' not in result and 'xyz' not in result and 'user:' not in result


def test_warning_preserves_original_exception_type_without_password(caplog):
    from vstacklens.application.connection_probe import log_connection_failure
    result = classify_connection_failure(TimeoutError('timed out fixture-secret-81'), '127.0.0.1',
                                         secrets=('fixture-secret-81',))
    log_connection_failure(result)
    assert 'exception=TimeoutError' in caplog.text
    assert 'fixture-secret-81' not in caplog.text


def test_legacy_certificate_failure_has_current_diagnostic_without_old_trust_text():
    result = {'category': 'certificate_untrusted', 'message': '证书不受信任', 'address': '192.0.2.10', 'port': 443,
              'suggested_actions': ['导入受信任的证书'], 'detail': 'certificate verify failed'}
    text = format_connection_diagnostic(result)
    assert '建立加密连接失败' in text and '192.0.2.10' in text
    assert '证书' not in text and 'certificate' not in text
    assert result['category'] == 'certificate_untrusted'  # Original history remains untouched.


@contextmanager
def local_tls_server(certificate):
    fixtures = Path(__file__).parent / 'fixtures' / 'connection_tls'
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(fixtures / certificate, fixtures / 'server-test-key.pem')
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen()
    server.settimeout(.1)
    port = server.getsockname()[1]
    stopped = threading.Event()

    def serve():
        while not stopped.is_set():
            try:
                client, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with client:
                    with context.wrap_socket(client, server_side=True):
                        pass
            except (ssl.SSLError, OSError):
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stopped.set()
        server.close()
        thread.join(timeout=2)
        assert not thread.is_alive()


@pytest.mark.parametrize(('certificate', 'expired'), [
    ('server-self-signed.pem', False),
    ('server-valid.pem', False),
    ('server-expired.pem', True),
])
def test_real_loopback_tls_and_public_certificate(certificate, expired):
    from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
    with local_tls_server(certificate) as port:
        cert = PyVmomiCollector('127.0.0.1', 'u', 'p', port)._tls_certificate_info('127.0.0.1', port)
    assert cert['subject'] and cert['issuer'] and cert['not_before'] and cert['not_after']
    assert len(cert['fingerprint'].split(':')) == 32
    assert (cert['days_remaining'] < 0) is expired


def test_real_closed_local_port_is_classified():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    listener.close()
    with pytest.raises(OSError) as caught:
        socket.create_connection(('127.0.0.1', port), timeout=1)
    assert classify_connection_failure(caught.value, '127.0.0.1', port)['category'] == 'port_unreachable'


def test_long_failure_is_not_truncated_in_saved_diagnostic(tmp_path, monkeypatch):
    from vstacklens.application import DesktopInspectionConfig, InspectionService
    from vstacklens.application.connection_probe import ProbeResult
    secret = 'fixture-password-9ab'
    class FailedCollector:
        def __init__(self, *_args, **_kwargs): pass
        def precheck(self): raise RuntimeError('SDK failed ' + 'x' * 6000 + ' ' + secret)
    monkeypatch.setattr('vstacklens.application.inspection_runner.PyVmomiCollector', FailedCollector)
    monkeypatch.setattr('vstacklens.application.inspection_runner.socket_probe', lambda *_args: ProbeResult('failed', '本地测试'))
    service = InspectionService(config_path=tmp_path / 'config.json')
    cfg = DesktopInspectionConfig(vcenter='127.0.0.1', username='test-user', password=secret,
        customer_name='测试客户', site_name='测试环境', db_path=tmp_path / 'test.db',
        report_output_dir=tmp_path / 'reports', rulepack_path=Path(__file__).resolve().parents[1] / 'rulepacks' / 'builtin-vsphere-v1')
    result = service.run_vcenter_inspection(cfg, persist_config=False)
    assert len(result.connection_diagnostic['detail']) > 6000
    assert secret not in result.connection_diagnostic['detail']


def test_old_diagnostic_success_is_not_latest_valid_and_cancelled_stays_cancelled(tmp_path):
    import json
    from vstacklens.application import InspectionService
    from vstacklens.db.connection import connect
    from test_history_compare import UUID_A, _add_run, _add_rule_result, _add_vcenter_object, _prepare_db
    db = _prepare_db(tmp_path)
    vc = 'vc-vc-a.example'
    with connect(db) as conn:
        for run_id, timestamp, status, diagnostic in (
            ('valid', '2026-09-01T10:00:00+00:00', 'success', False),
            ('legacy-diagnostic', '2026-09-02T10:00:00+00:00', 'success', True),
            ('cancelled-diagnostic', '2026-09-03T10:00:00+00:00', 'cancelled', True),
        ):
            _add_run(conn, run_id, vc, timestamp, run_status=status)
            _add_vcenter_object(conn, run_id, vc, UUID_A)
            _add_rule_result(conn, run_id, vc, 'VSL-VM-001', 'VirtualMachine', 'vm-1', 'app-01')
            if diagnostic:
                conn.execute("UPDATE inventory_objects SET properties_json=? WHERE run_id=? AND object_type='vCenter'",
                             (json.dumps({'collection_mode': 'connection_failed'}), run_id))
        conn.commit()
    service = InspectionService(config_path=tmp_path / 'config.json')
    rows = {item.run_id: item for item in service.list_report_history(db)}
    assert rows['legacy-diagnostic'].connection_failed
    assert not rows['cancelled-diagnostic'].connection_failed
    assert rows['cancelled-diagnostic'].run_status == 'cancelled'
    assert service.get_latest_valid_desktop_data(db, environment_id=vc).run_id == 'valid'


def test_dashboard_shows_latest_connection_failure_for_same_environment_only(tmp_path):
    import json
    from vstacklens.application import InspectionService
    from vstacklens.db.connection import connect
    from test_history_compare import UUID_A, _add_run, _add_rule_result, _add_vcenter_object, _prepare_db
    db = _prepare_db(tmp_path)
    vc_a, vc_b = 'vc-vc-a.example', 'vc-vc-b.example'
    with connect(db) as conn:
        for run_id, vc, timestamp, status in (
            ('valid-a', vc_a, '2026-09-01T10:00:00+00:00', 'success'),
            ('failed-a', vc_a, '2026-09-02T10:00:00+00:00', 'failed'),
            ('failed-b', vc_b, '2026-09-03T10:00:00+00:00', 'failed'),
        ):
            _add_run(conn, run_id, vc, timestamp, run_status=status)
            _add_vcenter_object(conn, run_id, vc, UUID_A)
            _add_rule_result(conn, run_id, vc, 'VSL-VM-001', 'VirtualMachine', 'vm-1', 'app-01')
            if status == 'failed':
                conn.execute("UPDATE inventory_objects SET properties_json=? WHERE run_id=? AND object_type='vCenter'",
                             (json.dumps({'collection_mode': 'connection_failed'}), run_id))
        conn.commit()
    service = InspectionService(config_path=tmp_path / 'config.json')
    result = service.get_latest_valid_desktop_data(db)
    assert result.run_id == 'valid-a' and result.latest_environment_connection_failed
    with connect(db) as conn:
        conn.execute("UPDATE inspection_runs SET run_status='cancelled' WHERE run_id='failed-a'")
        conn.commit()
    result = service.get_latest_valid_desktop_data(db)
    assert result.run_id == 'valid-a' and not result.latest_environment_connection_failed


def test_empty_dashboard_reports_connection_failure_without_claiming_health(tmp_path, qt_application_lifetime):
    from vstacklens.application import InspectionService
    from vstacklens.db.connection import connect
    from vstacklens.desktop.app import MainWindow
    from test_history_compare import _add_run, _prepare_db
    db = _prepare_db(tmp_path)
    with connect(db) as conn:
        _add_run(conn, 'failed-first', 'vc-vc-a.example', '2026-09-02T10:00:00+00:00', run_status='failed')
        conn.execute("UPDATE inspection_runs SET current_stage='connection_failed' WHERE run_id='failed-first'")
        conn.commit()
    service = InspectionService(config_path=tmp_path / 'config.json')
    result = service.get_latest_valid_desktop_data(db)
    assert not result.has_data and result.latest_environment_connection_failed
    window = MainWindow(service=service)
    try:
        window._populate_dashboard(result)
        assert window.dashboard_stack.currentIndex() == 0
        assert not window.dashboard_empty_task_status.isHidden()
        assert window.dashboard_empty_task_status.text() == '最近标准任务：连接失败'
    finally:
        window._begin_exit()


def test_unsafe_diagnostic_html_is_blocked_but_primary_reason_remains(tmp_path, monkeypatch, qt_application_lifetime):
    from vstacklens.application import DesktopInspectionConfig, InspectionService
    from vstacklens.application.connection_probe import ProbeResult
    from vstacklens.desktop.app import MainWindow
    from test_desktop_async_refresh import pump
    class FailedCollector:
        def __init__(self, *_args, **_kwargs): pass
        def precheck(self): raise ConnectionRefusedError('connection refused')
    monkeypatch.setattr('vstacklens.application.inspection_runner.PyVmomiCollector', FailedCollector)
    monkeypatch.setattr('vstacklens.application.inspection_runner.socket_probe', lambda *_args: ProbeResult('failed', '端口不可达'))
    def reject(*_args, **_kwargs): raise ValueError('模拟扫描拒绝')
    monkeypatch.setattr('vstacklens.application.artifact_safety.ensure_artifacts_safe', reject)
    service = InspectionService(config_path=tmp_path / 'config.json')
    cfg = DesktopInspectionConfig(vcenter='127.0.0.1', username='test-user', password='fixture-password-9ab',
        customer_name='测试客户', site_name='测试环境', db_path=tmp_path / 'test.db',
        report_output_dir=tmp_path / 'reports', rulepack_path=Path(__file__).resolve().parents[1] / 'rulepacks' / 'builtin-vsphere-v1')
    result = service.run_vcenter_inspection(cfg, persist_config=False)
    assert result.stage == 'connection_failed' and result.html_error
    assert not result.report_path.is_file() and result.docx_path is None and result.pdf_path is None
    service.save_config(cfg)
    window = MainWindow(service=service); window._plan_timer.stop()
    try:
        window.show(); window._open_standard_inspection(); window._inspection_completed(result)
        assert window.stage_label.text() == '无法连接 vCenter'
        assert window.status_label.text().splitlines()[0] == result.connection_diagnostic['message']
        assert '诊断报告未能交付' in window.result_summary.toPlainText()
        assert not window.open_report_button.isEnabled()
        assert 'fixture-password-9ab' not in window._last_connection_diagnostic
    finally:
        if not window._batch_closing: window._begin_exit()
        pump(qt_application_lifetime, lambda: window._exit_ready, timeout=12)


def test_unresolvable_name_is_classified_without_external_connection(monkeypatch):
    def no_dns(*_args, **_kwargs):
        raise socket.gaierror(socket.EAI_NONAME, 'getaddrinfo failed')
    monkeypatch.setattr(socket, 'getaddrinfo', no_dns)
    with pytest.raises(socket.gaierror) as caught:
        socket.getaddrinfo('does-not-exist.invalid', 443)
    assert classify_connection_failure(caught.value, 'does-not-exist.invalid')['category'] == 'dns_failure'


@pytest.mark.parametrize('certificate', ['server-self-signed.pem', 'server-valid.pem', 'server-expired.pem'])
def test_local_tls_reaches_sdk_and_saved_diagnosis_html(tmp_path, certificate):
    from vstacklens.application import DesktopInspectionConfig, InspectionService
    from test_tls_policy_20261102 import local_https
    with local_https(certificate) as (port, handler):
        service = InspectionService(config_path=tmp_path / 'config.json')
        cfg = DesktopInspectionConfig(vcenter=f'127.0.0.1:{port}', username='test-user',
            password='fixture-password-9ab', customer_name='测试客户', site_name='测试环境',
            db_path=tmp_path / 'test.db', report_output_dir=tmp_path / 'reports',
            rulepack_path=Path(__file__).resolve().parents[1] / 'rulepacks' / 'builtin-vsphere-v1')
        result = service.run_vcenter_inspection(cfg, persist_config=False)
    diagnostic = result.connection_diagnostic
    assert handler.requests >= 1
    assert result.stage == 'connection_failed' and diagnostic['category'] == 'sdk_unavailable'
    assert 'certificate' not in diagnostic and result.docx_path is None and result.pdf_path is None
    html = result.report_path.read_text(encoding='utf-8')
    assert diagnostic['message'] in html and '证书不受信任' not in html
    assert 'fixture-password-9ab' not in html


@pytest.mark.parametrize(('error', 'category'), [
    (ssl.SSLError('TLS handshake failed'), 'tls_handshake_failed'),
    (ConnectionRefusedError('connection refused'), 'port_unreachable'),
    (socket.gaierror(socket.EAI_NONAME, 'getaddrinfo failed'), 'dns_failure'),
    (vim.fault.InvalidLogin(), 'invalid_login'),
    (vim.fault.NoPermission(), 'permission_denied'),
    (RuntimeError('SDK unavailable'), 'sdk_unavailable'),
    (RuntimeError('unexpected failure'), 'other'),
])
def test_connection_failure_only_publishes_html_and_records_failed(tmp_path, monkeypatch, caplog, qt_application_lifetime, error, category):
    from vstacklens.application import DesktopInspectionConfig, InspectionService, InspectionState
    from vstacklens.application.connection_probe import ProbeResult
    from vstacklens.db.connection import connect

    class OfflineCollector:
        def __init__(self, *_args, **_kwargs):
            pass
        def precheck(self):
            raise error

    monkeypatch.setattr('vstacklens.application.inspection_runner.PyVmomiCollector', OfflineCollector)
    monkeypatch.setattr('vstacklens.application.inspection_runner.socket_probe',
                        lambda *_args: ProbeResult('failed', '离线测试端口不可达'))
    service = InspectionService(config_path=tmp_path / 'config.json')
    cfg = DesktopInspectionConfig(vcenter='127.0.0.1', username='test-user', password='fixture-password-9ab',
        customer_name='测试客户', site_name='测试环境', db_path=tmp_path / 'test.db',
        report_output_dir=tmp_path / 'reports', rulepack_path=Path(__file__).resolve().parents[1] / 'rulepacks' / 'builtin-vsphere-v1')
    result = service.run_vcenter_inspection(cfg, persist_config=False)
    assert result.state == InspectionState.FAILED and result.stage == 'connection_failed'
    assert result.connection_diagnostic['category'] == category
    assert result.report_path.is_file() and result.docx_path is None and result.pdf_path is None
    assert not list(result.report_dir.rglob('*.docx')) and not list(result.report_dir.rglob('*.pdf'))
    html = result.report_path.read_text(encoding='utf-8')
    assert result.connection_diagnostic['message'] in html
    assert 'fixture-password-9ab' not in html and 'fixture-password-9ab' not in caplog.text
    assert category in caplog.text
    assert 'certificate_sha256' not in caplog.text
    with connect(cfg.db_path) as conn:
        row = conn.execute('SELECT run_status,current_stage FROM inspection_runs WHERE run_id=?', (result.run_id,)).fetchone()
        reports = conn.execute('SELECT report_type FROM reports WHERE run_id=?', (result.run_id,)).fetchall()
    assert tuple(row) == ('failed', 'connection_failed')
    assert [row[0] for row in reports] == ['html_package']
    history = service.list_report_history(cfg.db_path)
    assert history[0].connection_failed
    from vstacklens.application.batch_inspection import BatchInspectionService
    batch_status = BatchInspectionService(cfg.db_path)._result_states(result.run_id, ('fixture-password-9ab',))
    assert batch_status['state'] == 'failed'
    assert batch_status['analysis_state'] == 'unavailable' and batch_status['delivery_state'] == 'complete'
    assert '仅生成 HTML 连接诊断报告' in batch_status['reason']
    assert batch_status['reason'].splitlines()[0] == result.connection_diagnostic['message']
    assert '建议：' in batch_status['reason'] and '技术详情：' in batch_status['reason']
    assert 'fixture-password-9ab' not in batch_status['reason']
    archive = next(item for item in service.list_environment_archives(cfg.db_path) if item.latest_run_id == result.run_id)
    assert '连接失败' in archive.collection_result

    from vstacklens.desktop.app import MainWindow
    from test_desktop_async_refresh import pump
    service.save_config(cfg)
    window = MainWindow(service=service)
    window._plan_timer.stop()
    try:
        window.show()
        window._open_standard_inspection()
        window._inspection_completed(result)
        assert window.stage_label.text() == '无法连接 vCenter'
        assert window.status_label.text().splitlines()[0] == result.connection_diagnostic['message']
        assert all(action in window.status_label.text() for action in result.connection_diagnostic['suggested_actions'])
        assert result.connection_diagnostic['detail'] in window.result_summary.toPlainText()
        assert window.copy_diagnostic_button.isEnabled()
        window._copy_connection_diagnostic()
        assert 'fixture-password-9ab' not in qt_application_lifetime.clipboard().text()
        pump(qt_application_lifetime, lambda: window._data_refresh_worker is None and window._data_refresh_pending is None and window._data_refresh_last is not None and window._data_refresh_last.environment_id == window._environment_id, timeout=12)
        assert window.inspection_latest_state.text() == '连接失败'
        assert window.inspection_tasks_table.item(0, 3).text() == ''
        assert window.inspection_tasks_table.cellWidget(0, 3).text() == '连接失败'
        window.go_to_module('report_center')
        pump(qt_application_lifetime, lambda: window._report_scan_worker is None, timeout=12)
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QLabel

        table = window.report_list
        row = next(row for row in range(table.rowCount())
                   if window._report_items[table.item(row, 0).data(Qt.UserRole)].run_id == result.run_id)
        assert table.item(row, 3).text() == '连接失败 · HTML'
        badges = table.cellWidget(row, 3).findChildren(QLabel)
        assert [badge.text() for badge in badges] == ['连接失败', 'HTML']
        assert badges[0].property("pill") == "P1"
    finally:
        if not window._batch_closing:
            window._begin_exit()
        pump(qt_application_lifetime, lambda: window._exit_ready, timeout=12)
