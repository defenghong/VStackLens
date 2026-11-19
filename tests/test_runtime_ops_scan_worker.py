"""Large artifacts stay fail-closed and preserve the original scan semantics."""
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import zipfile
from urllib.parse import quote, quote_plus

import pytest

from vstacklens.application import artifact_safety as safety


def legacy_reasons(text, secrets=()):
    """Independent reference using the original complete-string expressions."""
    result = set()
    if safety.BEARER_CREDENTIAL.search(text):
        result.add('包含 Bearer token')
    if safety.AUTH_HEADER.search(text):
        result.add('包含 Authorization 敏感字段')
    for match in safety.CREDENTIAL_ASSIGNMENT.finditer(text):
        value = next((part for part in match.groups()[1:] if part is not None), '').strip()
        if value[:1] in ('[', '{') and value[-1:] in (']', '}') and not value[1:-1].strip():
            continue
        if value.casefold() not in safety.REDACTED_VALUES:
            result.add('包含凭据或会话字段')
            if match['field'].casefold() == 'authorization':
                result.add('包含 Authorization 敏感字段')
    if safety.PRIVATE_KEY.search(text):
        result.add('包含私钥')
    if safety.CREDENTIAL_URL.search(text):
        result.add('包含 URL 凭据')
    if any(match[1].strip().casefold() not in safety.REDACTED_VALUES
           for match in safety.CREDENTIAL_XML.finditer(text)):
        result.add('包含 XML 凭据或会话值')
    folded = text.casefold()
    if any(candidate.casefold() in folded for secret in secrets if secret
           for candidate in (secret, quote(secret, safe=''), quote_plus(secret))):
        result.add('包含本次会话凭据')
    return result


def test_candidate_scan_preserves_complete_regex_results_for_synthetic_cases():
    random.seed(20261109)
    names = ['password', 'host_password', 'service_account-password', 'passwd', 'pwd',
             'key_passphrase', 'client_secret', 'credentials', 'proxy-authorization',
             'set_cookie', 'avi-session_id', 'sessiontoken', 'csrf_token', 'access_token',
             'TOKEN', 'api_key', 'license-keys', 'privatekey', 'apı_key', 'ſecret']
    values = ['"abc"', "'abc'", 'null', '[]', '{}', '[a=b]', '[redacted]',
              '"no end', "'no end", '"a\\\"b"', 'long_token_value', '  ']
    noise = ['', 'a', ' ', '"', "'", '.', '\n', '-', '_', 'ı', '中', '∞']
    for _ in range(3000):
        text = ''.join(random.choice(noise) + random.choice(names) + random.choice(['=', ':', ' = ', ' : ', ''])
                       + random.choice(values) + random.choice(noise) for _ in range(random.randrange(1, 5)))
        expected = [(m.span(), m.groups()) for m in safety.CREDENTIAL_ASSIGNMENT.finditer(text)]
        actual = [(m.span(), m.groups()) for m in safety._assignment_matches(text, text.casefold())]
        assert actual == expected
        assert safety._credential_reasons_local(text) == legacy_reasons(text)


@pytest.mark.parametrize('snippet,expected', [
    ('password=synthetic-credential', '包含凭据或会话字段'),
    ('access_token=synthetic-credential', '包含凭据或会话字段'),
    ('https://reader:synthetic-credential@example.invalid/', '包含 URL 凭据'),
    ('<api_key>synthetic-credential</api_key>', '包含 XML 凭据或会话值'),
    ('Bearer abcdefghijklmnopqrstuvwxyz', '包含 Bearer token'),
    ('-----BEGIN PRIVATE KEY-----', '包含私钥'),
])
@pytest.mark.parametrize('boundary', (32768, 65536))
def test_sensitive_values_spanning_pipe_or_threshold_boundaries_are_found(tmp_path, snippet, expected, boundary):
    text = ('x ' * boundary)[:boundary - 4] + ' ' + snippet + ' ' + 'z ' * 35000
    assert expected in legacy_reasons(text)
    assert safety.credential_reasons(text) == legacy_reasons(text)
    path = tmp_path / 'evidence.txt'
    path.write_text(text, encoding='utf-8')
    assert {item.reason for item in safety.scan_artifacts([path], customer_copy=False)} == legacy_reasons(text)


def test_compressed_large_content_is_scanned_and_unknown_members_still_fail(tmp_path):
    path = tmp_path / 'evidence.zip'
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('data.txt', ('x ' * 32768)[:32765] + ' password=synthetic-credential ' + 'z ' * 50000)
    assert path.stat().st_size < safety._SCAN_PROCESS_THRESHOLD
    assert '包含凭据或会话字段' in {x.reason for x in safety.scan_artifacts([path], customer_copy=False)}
    with zipfile.ZipFile(path, 'a') as archive:
        archive.writestr('opaque.bin', b'not scannable')
    assert any(x.reason.startswith('无法扫描') for x in safety.scan_artifacts([path], customer_copy=False))


def test_worker_failure_blocks_instead_of_accepting_artifacts_or_fields(tmp_path, monkeypatch):
    path = tmp_path / 'evidence.txt'
    path.write_text('x' * 70000, encoding='utf-8')
    monkeypatch.setattr(safety, '_run_scan_worker', lambda *a, **kw: (_ for _ in ()).throw(OSError('synthetic')))
    assert any(item.reason.startswith('无法扫描') for item in safety.scan_artifacts([path]))
    assert safety.credential_reasons('x' * 70000) == {'无法有效扫描凭据'}


def test_large_scan_receipt_requires_identical_bytes_and_secret_scope(tmp_path, monkeypatch):
    path = tmp_path / 'evidence.txt'
    path.write_text('x' * 70000, encoding='utf-8')
    original = safety._run_scan_worker
    calls = []
    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(safety, '_run_scan_worker', counted)
    with safety.scan_receipt_scope():
        assert not safety.scan_artifacts([path], secrets=('known-synthetic-secret',), customer_copy=False)
        assert len(calls) == 1
        assert not safety.scan_artifacts([path], secrets=('known-synthetic-secret',), customer_copy=False)
        assert len(calls) == 1
        path.write_text('x' * 69975 + ' password=synthetic-value', encoding='utf-8')
        assert safety.scan_artifacts([path], secrets=('known-synthetic-secret',), customer_copy=False)
        assert len(calls) == 2
        path.write_text('x' * 70000 + ' changed-secret', encoding='utf-8')
        assert safety.scan_artifacts([path], secrets=('changed-secret',), customer_copy=False)
        assert len(calls) == 3


def test_desktop_scan_worker_entry_runs_without_starting_ui():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1] / 'src')
    request = json.dumps({'mode': 'credential', 'secrets': []}).encode() + b'\npassword=synthetic-value'
    result = subprocess.run([sys.executable, '-m', 'vstacklens.desktop', safety._SCAN_WORKER_ARGUMENT],
                            input=request, capture_output=True, timeout=30, env=env)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['reasons'] == ['包含凭据或会话字段']


@pytest.mark.skipif(os.name != 'nt', reason='Windows windowed process behavior')
@pytest.mark.parametrize('mode', ('credential', 'redact'))
def test_windowed_worker_uses_inherited_pipes_without_python_standard_streams(mode):
    pythonw = Path(sys.executable).with_name('pythonw.exe')
    if not pythonw.is_file():
        pytest.skip('pythonw is unavailable')
    source = str(Path(__file__).resolve().parents[1] / 'src')
    code = ("import sys; saved=(sys.stdin,sys.stdout);sys.stdin=None;sys.stdout=None;"
            "sys.path.insert(0,sys.argv[1]);"
            "from vstacklens.application.artifact_safety import _scan_worker_main;"
            "sys.exit(_scan_worker_main())")
    text = 'x ' * 35000 + 'password=synthetic-value'
    request = json.dumps({'mode': mode, 'secrets': []}).encode() + b'\n' + text.encode('utf-8')
    result = subprocess.run([str(pythonw), '-I', '-c', code, source], input=request,
                            capture_output=True, timeout=30)
    assert result.returncode == 0
    if mode == 'credential':
        assert json.loads(result.stdout)['reasons'] == ['包含凭据或会话字段']
    else:
        assert result.stdout.decode('utf-8') == 'x ' * 35000 + 'password=[已隐藏]'
