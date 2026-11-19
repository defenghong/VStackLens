import zipfile

import pytest

from vstacklens.application.diagnostic_bundle import export_diagnostic_bundle


def test_bundle_whitelists_sources_and_redacts_credentials(tmp_path):
    logs, reports = tmp_path / 'logs', tmp_path / 'reports'
    logs.mkdir()
    (logs / 'vstacklens-desktop.log').write_text(
        '2026-11-09 00:00:00,000 ERROR [vstacklens.worker] 阶段=采集 异常类型=RuntimeError synthetic-secret\n'
        '2026-11-09 00:00:01,000 INFO [vstacklens.worker] vCenter inspection progress stage=collecting_hosts percent=30\n',
        encoding='utf-8')
    (logs / 'other.db').write_text('database contents', encoding='utf-8')
    (logs / 'crash-20261109.log').write_text('Current thread 0x0001\n  File "D:\\private\\app.py", line 42 in worker\n  opaque-secret', encoding='utf-8')
    run = reports / 'run'
    run.mkdir(parents=True)
    (run / 'engineering_diagnostics.md').write_text('# VStackLens 工程诊断\n运行摘要 synthetic-secret\n- failed：2', encoding='utf-8')
    (run / 'customer_report.html').write_text('customer report content', encoding='utf-8')
    result = export_diagnostic_bundle(tmp_path / 'bundle.zip', log_dir=logs, report_root=reports,
                                      secrets=('synthetic-secret',))
    with zipfile.ZipFile(result) as archive:
        assert set(archive.namelist()) == {'metadata.json', 'logs/log-1.txt', 'logs/log-2.txt', 'diagnostics/run-1.md'}
        content = b'\n'.join(archive.read(name) for name in archive.namelist())
        assert b'opaque-secret' not in content and b'app.py:42:worker' in content
        assert b'synthetic-secret' not in content
        assert b'synthetic-secret' not in archive.read('diagnostics/run-1.md')
        assert b'collecting_hosts' in content
        assert b'customer report' not in content
    with pytest.raises(FileExistsError):
        export_diagnostic_bundle(result, log_dir=logs, report_root=reports)
