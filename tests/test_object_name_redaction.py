import json

import pytest

from vstacklens.application.artifact_safety import sanitize_text, scan_artifacts
from vstacklens.application.connection_probe import redact_diagnostic_credentials
from vstacklens.products.customer_text import client_text


@pytest.mark.parametrize('name', ['secret-shenji', 'token-api-01', 'session-server', 'password-vault',
                                 'vm_secret_token', '/os_bak', '/config_bak', '[datastore] vm_token/disk_secret.vmdk'])
def test_names_are_not_credentials(name):
    assert sanitize_text(name) == name
    assert redact_diagnostic_credentials(name) == name
    assert client_text(name, identifier=True) == name


@pytest.mark.parametrize('path', ['/os_bak', '/config_bak', '/dev/mapper/nsx-config__bak',
                                 '[共享存储] vm_secret/disk_token.vmdk'])
def test_paths_inside_prose_keep_original_spelling(path):
    assert path in client_text('分区或文件：' + path + '；runtime_state 已返回。')
    assert '运行状态' in client_text('分区或文件：' + path + '；runtime_state 已返回。')


@pytest.mark.parametrize('text', ['password=do-not-leak', 'token: do-not-leak', '"secret": "do-not-leak"',
                                 "'api_key'='do-not-leak'", 'cookie={do-not-leak}'])
def test_actual_assignment_values_still_redacted_and_scan_clean(tmp_path, text):
    for scrub in (sanitize_text, redact_diagnostic_credentials):
        value = scrub(text)
        assert 'do-not-leak' not in value and '[已隐藏]' in value
        path = tmp_path / 'safe.txt'
        path.write_text(value, 'utf-8')
        assert not scan_artifacts([path], customer_copy=False)


def test_redacted_json_remains_valid_and_keeps_the_field():
    assert json.loads(sanitize_text('{"password":"do-not-leak"}')) == {'password': '[已隐藏]'}


@pytest.mark.parametrize('value', ['password=do-not-leak', 'Bearer do-not-leak',
                                  '<password>do-not-leak</password>', 'https://user:do-not-leak@example.invalid',
                                  '-----BEGIN PRIVATE KEY-----'])
def test_raw_secrets_are_still_blocked_by_the_artifact_gate(tmp_path, value):
    path = tmp_path / 'unsafe.txt'
    path.write_text(value, 'utf-8')
    assert scan_artifacts([path], customer_copy=False)
