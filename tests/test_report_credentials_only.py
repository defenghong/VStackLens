import json

import pytest

from vstacklens.application.artifact_safety import ensure_artifacts_safe, redact_record_credentials, UnsafeArtifactError
from vstacklens.application.inspection_runner import InspectionRunner
from vstacklens.products.model import sanitize_public
from vstacklens.products.reporting import build_integrated_report
from vstacklens.reports.product_evidence import _evidence_content
from test_integrated_product_grades import graded_module


def test_customer_values_and_names_survive_collection_and_evidence(tmp_path):
    values = {'name': 'Bearer Monitor', 'object_key': 'vm-932', 'username': 'customer-operator',
              'path': r'C:\Users\operator\secret-token.vmx', 'mount': '/tmp/config_bak',
              'certificate_subject': 'CN=token-server, OU=Network Ops', 'app-secret': 'VM group'}
    raw = {**values, 'apiKey': 'forbidden-key', 'session_token': 'forbidden-session'}
    assert InspectionRunner._redact_inventory(raw, ()) == values
    assert sanitize_public(raw) == values
    target, module = graded_module('nsx')
    module['checks'][0]['values']['customer_data'] = values
    report = build_integrated_report('preserve-customer-data', [target], [module], '现场管理检查')
    filename, content = _evidence_content(report)
    path = tmp_path / filename
    path.write_bytes(content)
    ensure_artifacts_safe([path])
    assert json.loads(content)['modules'][0]['checks'][0]['values']['customer_data'] == values


@pytest.mark.parametrize('text', [
    'Authorization: Basic U0VDUkVU', 'accessToken=opaque-runtime-token',
    'sftp://backup-user:backup-password@example.invalid/data',
    '-----BEGIN PRIVATE KEY-----\nprivate-data\n-----END PRIVATE KEY-----',
])
def test_credentials_are_removed_at_collection_and_blocked_at_delivery(tmp_path, text):
    filename = tmp_path / 'evidence.json'
    filename.write_text(json.dumps({'message': text}), 'utf-8')
    with pytest.raises(UnsafeArtifactError):
        ensure_artifacts_safe([filename])
    cleaned = redact_record_credentials({'message': text})
    assert cleaned['message'] != text
    filename.write_text(json.dumps(cleaned, ensure_ascii=False), 'utf-8')
    ensure_artifacts_safe([filename])


def test_unlabelled_known_password_still_blocks_engineering_output():
    target, module = graded_module('nsx')
    module['checks'][0]['values']['note'] = 'known-session-password'
    report = build_integrated_report('known-secret', [target], [module], '现场管理检查')
    with pytest.raises(UnsafeArtifactError, match='凭据'):
        _evidence_content(report, secrets=('known-session-password',))
