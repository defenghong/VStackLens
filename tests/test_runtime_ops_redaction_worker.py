"""Large diagnostic redaction keeps its exact output without blocking the UI GIL."""
import logging
from pathlib import Path
import zipfile

import pytest

from vstacklens.application import artifact_safety as safety
from vstacklens.application.diagnostic_bundle import export_diagnostic_bundle
from vstacklens.application.logging_config import _CredentialSafeFormatter


def test_large_redaction_preserves_original_syntax_and_known_secret_handling():
    prefix = ('x ' * 32768)[:32765] + ' '
    suffix = ' z' * 40000
    text = (prefix + 'password=synthetic-password api_key="synthetic-api" '
            'https://reader:synthetic-pass@example.invalid/ '
            '<password>synthetic-xml</password> known-synthetic-secret ' + suffix)
    expected = (prefix + 'password=[已隐藏] api_key="[已隐藏]" '
                'https://example.invalid/ <password>[已隐藏]</password> [已隐藏] ' + suffix)
    assert safety.redact_credentials(text, 'known-synthetic-secret') == expected


def test_large_sanitization_preserves_path_replacement_and_truncation():
    prefix = 'x ' * 35000
    text = prefix + ' C:\\Users\\alice\\Documents\\test.txt Traceback TimeoutError api_key=synthetic-key'
    expected = prefix + ' [本机路径已隐藏] 异常摘要 连接超时 api_key=[已隐藏]'
    assert safety.sanitize_text(text, max_chars=None) == expected
    assert safety.sanitize_text(text, max_chars=len(prefix) + 18) == expected[:len(prefix) + 18]


def test_large_redaction_roundtrips_nonstandard_unicode_without_leaking(tmp_path):
    text = 'x ' * 35000 + '\ud800 password=synthetic-value'
    result = safety.redact_credentials(text)
    assert result == 'x ' * 35000 + '\ud800 password=[已隐藏]'


def test_redaction_worker_failure_never_falls_back_to_unredacted_log(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError('synthetic worker failure')
    monkeypatch.setattr(safety, '_run_text_transform_worker', fail)
    value = 'x ' * 35000 + 'password=synthetic-secret'
    with pytest.raises(RuntimeError):
        safety.redact_credentials(value)
    record = logging.LogRecord('synthetic', logging.ERROR, __file__, 1, value, (), None)
    rendered = _CredentialSafeFormatter().format(record)
    assert rendered == '日志敏感内容处理失败，原文已隐藏。'
    assert 'synthetic-secret' not in rendered


def test_large_diagnostic_projection_uses_worker_and_keeps_credentials_out(tmp_path, monkeypatch):
    log_dir = tmp_path / 'logs'
    log_dir.mkdir()
    line = '2026-11-09 13:00:00,000 INFO stage=collect percent=42\n'
    (log_dir / 'vstacklens-desktop.log').write_text(line * 3000 + 'synthetic-secret\n', encoding='utf-8')
    original = safety._run_text_transform_worker
    modes = []
    def observe(mode, *args, **kwargs):
        modes.append(mode)
        return original(mode, *args, **kwargs)
    monkeypatch.setattr(safety, '_run_text_transform_worker', observe)
    destination = tmp_path / 'diagnostics.zip'
    assert export_diagnostic_bundle(destination, log_dir=log_dir, report_root=tmp_path / 'reports',
                                    secrets=('synthetic-secret',)) == destination
    assert 'redact' in modes
    with zipfile.ZipFile(destination) as archive:
        log = archive.read('logs/log-1.txt').decode('utf-8')
        assert 'synthetic-secret' not in log
        assert log.count('巡检阶段=collect 进度=42%') == 3000
