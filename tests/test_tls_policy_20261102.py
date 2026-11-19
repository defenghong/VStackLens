"""Offline VMware TLS policy and certificate evidence regression tests."""
from __future__ import annotations

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
import ssl
import threading

import pytest
from pyVmomi import vim

from vstacklens.application.connection_probe import classify_connection_failure
from vstacklens.collection import tls_policy
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector

FIXTURES = Path(__file__).parent / 'fixtures' / 'connection_tls'


@contextmanager
def local_https(certificate):
    class Handler(BaseHTTPRequestHandler):
        requests = 0
        def do_GET(self):
            type(self).requests += 1
            self.send_response(200); self.end_headers(); self.wfile.write(b'not-vsphere-sdk')
        def do_POST(self):
            type(self).requests += 1
            self.send_response(200); self.end_headers(); self.wfile.write(b'not-vsphere-sdk')
        def log_message(self, *_args):
            pass
    server = HTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(FIXTURES / certificate, FIXTURES / 'server-test-key.pem')
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, Handler
    finally:
        server.shutdown(); server.server_close(); thread.join(5)
        assert not thread.is_alive()


@pytest.mark.parametrize('certificate,expired', [
    ('server-self-signed.pem', False),
    ('server-valid.pem', False),  # DNS SAN does not match the IP used here.
    ('server-expired.pem', True),
])
def test_real_https_reaches_sdk_and_reads_both_certificate_inspection_paths(certificate, expired):
    with local_https(certificate) as (port, handler):
        collector = PyVmomiCollector('127.0.0.1', 'offline-user', 'offline-password', port, ssl_verify=True, timeout=3)
        with pytest.raises(Exception) as caught:
            collector.precheck()
        assert handler.requests >= 1, 'TLS completed and the SDK endpoint was reached'
        assert classify_connection_failure(caught.value, '127.0.0.1', port)['category'] == 'sdk_unavailable'
        vc_days = collector._certificate_days_remaining()
        vc = collector._vcenter_certificate_info
        host = collector._tls_certificate_info('127.0.0.1', port)
        for info in (vc, host):
            assert info['subject'] and info['issuer'] and info['not_after']
            assert isinstance(info['days_remaining'], int)
            assert (info['days_remaining'] < 0) is expired
        assert vc_days == vc['days_remaining'] == host['days_remaining']


@pytest.mark.parametrize(('error', 'category'), [
    (ConnectionRefusedError('connection refused'), 'port_unreachable'),
    (socket.gaierror(socket.EAI_NONAME, 'getaddrinfo failed'), 'dns_failure'),
    (vim.fault.InvalidLogin(), 'invalid_login'),
    (vim.fault.NoPermission(), 'permission_denied'),
    (RuntimeError('SDK unavailable'), 'sdk_unavailable'),
    (ssl.SSLError('TLS handshake failed'), 'tls_handshake_failed'),
    (RuntimeError('unexpected problem'), 'other'),
])
def test_failure_classification_preserves_reason_without_credentials(error, category):
    item = classify_connection_failure(error, '127.0.0.1', secrets=('offline-password',))
    assert item['category'] == category and item['message'] and item['suggested_actions']
    assert 'offline-password' not in item['detail']


def test_policy_value_is_shared_by_product_and_vmware_collectors(monkeypatch):
    from vstacklens.application.inspection_service import DesktopInspectionConfig
    from vstacklens.application.upgrade_compat_service import UpgradeCompatConfig
    from vstacklens.collection.capability_probe import PyVmomiCapabilityProbe
    from vstacklens.collection.pci_collector import PyVmomiPciCollector
    from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
    from vstacklens.deep.vcenter_rest import VCenterRestReadClient
    from vstacklens.deep.connection import VCenterConnectionInfo, EsxiHostConnectionInfo
    from vstacklens.products.model import SessionCredential, TargetRef
    from vstacklens.products.transport import ReadTransport
    monkeypatch.setattr(tls_policy, 'VERIFY_PEER_CERTIFICATE', True)
    assert PyVmomiCollector('x', 'u', 'p', ssl_verify=False).ssl_verify is True
    assert PyVmomiCapabilityProbe('x', 'u', 'p', ssl_verify=False).ssl_verify is True
    assert PyVmomiPciCollector('x', 'u', 'p', ssl_verify=False).ssl_verify is True
    assert PyVmomiDeepCollector('x', 'u', 'p', ssl_verify=False).ssl_verify is True
    assert DesktopInspectionConfig(ssl_no_verify=True).normalized().ssl_no_verify is False
    assert UpgradeCompatConfig(ssl_verify=False).normalized().ssl_verify is True
    assert VCenterConnectionInfo('x', 'u', 'p').ssl_verify is True
    assert EsxiHostConnectionInfo('h', 'x', 'u', 'p').ssl_verify is True
    assert VCenterRestReadClient('x', 'u', 'p', ssl_verify=False)._ssl_context.verify_mode == ssl.CERT_REQUIRED
    target = TargetRef(target_id='target', product='nsx', customer_id='customer', site_id='site', name='test', host='127.0.0.1',
                       port=443, username='', customer_name='test', site_name='test', enabled=True)
    transport = ReadTransport(target, SessionCredential('u', 'p'), {})
    assert transport._context.verify_mode == ssl.CERT_REQUIRED


def test_saved_schedule_ignores_legacy_certificate_flag_but_checks_target_identity(monkeypatch):
    from types import SimpleNamespace
    from vstacklens.application.batch_inspection import target_snapshot
    from vstacklens.application.scheduled_inspection import ScheduledInspectionService
    profile = SimpleNamespace(environment_id='env-1', name='a', customer_id='c', customer_name='customer',
                              site_id='s', site_name='site', host='192.0.2.1', port=443,
                              username='operator', ssl_verify=True, enabled=True)
    frozen = {**target_snapshot(profile), 'ssl_verify': False}
    service = ScheduledInspectionService.__new__(ScheduledInspectionService)
    service.store = SimpleNamespace(path='unused')
    service.batch = SimpleNamespace(_ambiguity_reason=lambda *_: '')
    monkeypatch.setattr('vstacklens.application.scheduled_inspection.list_archives', lambda _path: [profile])
    assert service._target_reason({'targets': [frozen]}) == ''
    frozen['host'] = '192.0.2.2'
    assert '变化' in service._target_reason({'targets': [frozen]})


@pytest.mark.parametrize('policy_value', [False, True])
@pytest.mark.parametrize('legacy_flag', [False, True])
def test_cli_uses_the_shared_policy_regardless_of_legacy_flag(tmp_path, monkeypatch, capsys, policy_value, legacy_flag):
    from types import SimpleNamespace
    from vstacklens import cli
    seen = []
    class Runner:
        def run_vcenter(self, request):
            seen.append(request.ssl_no_verify)
            return SimpleNamespace(connection_failed=False, report_path=tmp_path/'report',
                                   docx_path=None, docx_error=None, pdf_path=None, pdf_error=None)
    monkeypatch.setattr(tls_policy, 'VERIFY_PEER_CERTIFICATE', policy_value)
    monkeypatch.setattr(cli, 'InspectionRunner', Runner)
    args = ['run-vcenter', '--db', str(tmp_path/'db'), '--rulepack', str(tmp_path/'rules'),
            '--vcenter', '127.0.0.1', '--username', 'fixture-user', '--password', 'fixture-secret']
    if legacy_flag:
        args.append('--ssl-no-verify')
    parsed = cli.build_parser().parse_args(args)
    parsed.func(parsed)
    assert seen == [not policy_value]
    assert 'fixture-secret' not in capsys.readouterr().out


@pytest.mark.parametrize('policy_value', [False, True])
def test_desktop_connection_worker_uses_the_shared_policy(monkeypatch, qt_application_lifetime, policy_value):
    from vstacklens.desktop.app import ConnectionTestWorker
    calls = []
    class Collector:
        def __init__(self, host, username, password, port, ssl_verify):
            calls.append(ssl_verify)
        def precheck(self): pass
    monkeypatch.setattr(tls_policy, 'VERIFY_PEER_CERTIFICATE', policy_value)
    monkeypatch.setattr('vstacklens.collection.pyvmomi_collector.PyVmomiCollector', Collector)
    worker = ConnectionTestWorker('127.0.0.1', 443, 'fixture-user', 'fixture-secret')
    worker.run()
    assert calls == [policy_value]


def test_default_policy_does_not_check_name_or_chain():
    context = tls_policy.create_ssl_context()
    assert context.verify_mode == ssl.CERT_NONE and not context.check_hostname


@pytest.mark.parametrize(('rule_id', 'path'), [
    ('VSL-VC-005', 'certificate_days_remaining'),
    ('VSL-HOST-008', 'host_certificate_days_remaining'),
])
@pytest.mark.parametrize(('days', 'expected'), [(-1, 'P1'), (30, 'P1'), (31, 'P2'), (90, 'P2'), (91, None)])
def test_existing_certificate_rules_keep_expiry_boundaries(rule_id, path, days, expected):
    from vstacklens.reports.customer_caliber import yaml_rules
    from vstacklens.rules.safe_expression import SafeExpressionEngine
    rule = yaml_rules()[rule_id]
    values = {path: days, **{key: value['default'] for key, value in rule['parameters'].items()}}
    expression = SafeExpressionEngine()
    failed = expression.evaluate(rule['condition']['fail_when'], values)
    passed = expression.evaluate(rule['condition']['pass_when'], values)
    assert passed is (expected is None) and failed is (expected is not None)
    if failed:
        level = next(item['level'] for item in rule['severity_policy']['rules'] if expression.evaluate(item['when'], values))
        assert level == expected
