import json
from pathlib import Path
import os
import subprocess
import sys

import pytest

from test_upgrade_compat_service import _Collector, _import_data
from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.upgrade_compat_service import UpgradeCompatConfig, UpgradeCompatService
from vstacklens.db.connection import connect


def _run(tmp_path, *, collector=None):
    db = tmp_path / 'compat.db'
    service = UpgradeCompatService(collector_factory=lambda _: collector or _Collector())
    _import_data(service, db)
    config = UpgradeCompatConfig(target_release='ESXi 8.0 U3', db_path=db, report_dir=tmp_path / 'reports',
        vcenter_host='192.0.2.10', username='offline-session-user-912', password='offline-session-secret-963', customer_name='离线客户')
    return service, config


def test_c08_formal_service_publishes_both_formats_and_report_center_uses_the_same_saved_levels(tmp_path):
    service, config = _run(tmp_path)
    result = service.run(config)
    assert result.html_path.is_file() and result.pdf_path.is_file() and not result.pdf_error
    assert result.html_path.stem == result.pdf_path.stem == result.report_dir.name
    with connect(config.db_path) as conn:
        rows = conn.execute('SELECT report_type,report_status FROM upgrade_compat_reports WHERE run_id=?', (result.run_id,)).fetchall()
        assert {(row[0], row[1]) for row in rows} == {('upgrade_compat_html', 'success'), ('upgrade_compat_pdf', 'success')}
        items = InspectionService.__new__(InspectionService)._upgrade_compat_report_items(conn)
        dump = '\n'.join(conn.iterdump())
    item = items[0]
    assert set(item.available_formats) == {'HTML', 'PDF'}
    assert item.risk_summary == result.summary['levels']
    assert config.password not in dump and config.username not in dump
    for path in result.report_dir.rglob('*'):
        if path.suffix in {'.json', '.html'}:
            text = path.read_text('utf-8')
            assert config.password not in text and config.username not in text
    result.pdf_path.unlink()  # Isolated test artifact: verify a missing registered file is no longer offered.
    with connect(config.db_path) as conn:
        missing = InspectionService.__new__(InspectionService)._upgrade_compat_report_items(conn)[0]
    assert set(missing.available_formats) == {'HTML'} and 'PDF 文件缺失' in missing.status


@pytest.mark.parametrize('error', [RuntimeError('离线编译器不可用'), PermissionError('离线发布目录不可写')])
def test_pdf_compilation_or_publication_failure_keeps_html_and_records_partial_delivery(tmp_path, monkeypatch, error):
    service, config = _run(tmp_path)
    monkeypatch.setattr('vstacklens.reports.specialist_pdf.render_specialist_pdf', lambda *a, **k: (_ for _ in ()).throw(error))
    result = service.run(config)
    assert result.html_path.is_file() and result.pdf_path is None and str(error) in result.pdf_error
    assert result.summary['delivery']['html'] == 'success' and result.summary['delivery']['pdf'] == 'failed'
    with connect(config.db_path) as conn:
        item = InspectionService.__new__(InspectionService)._upgrade_compat_report_items(conn)[0]
        state = conn.execute("SELECT report_status,error_message FROM upgrade_compat_reports WHERE report_type='upgrade_compat_pdf'").fetchone()
    assert item.status == 'HTML 可用，PDF 未生成' and set(item.available_formats) == {'HTML'}
    assert state[0] == 'failed' and str(error) in state[1]


def test_known_credential_is_removed_from_compatibility_evidence_before_persistence(tmp_path):
    class SecretCollector(_Collector):
        def collect(self, *args):
            value = super().collect(*args)
            value['objects'][0]['model'] = 'offline-session-secret-963'
            return value
    service, config = _run(tmp_path, collector=SecretCollector())
    result = service.run(config)
    assert result.html_path.is_file() and result.pdf_path.is_file()
    with connect(config.db_path) as conn:
        row = conn.execute('SELECT run_status,error_message FROM upgrade_compat_runs').fetchone()
        dump = '\n'.join(conn.iterdump())
    assert row[0] == 'success' and config.password not in dump
    for path in result.report_dir.rglob('*.json'):
        assert config.password not in path.read_text('utf-8')


def test_returning_a_pdf_filename_without_a_file_is_partial_delivery(tmp_path, monkeypatch):
    service, config = _run(tmp_path)
    monkeypatch.setattr('vstacklens.reports.specialist_pdf.render_specialist_pdf', lambda *a, **k: tmp_path / 'missing.pdf')
    result = service.run(config)
    assert result.html_path.is_file() and result.pdf_path is None
    assert '未实际生成' in result.pdf_error and result.summary['delivery']['pdf'] == 'failed'


def test_report_projection_imports_in_a_fresh_process_without_desktop_initialization(tmp_path):
    env = {**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'src'), 'PYTHONDONTWRITEBYTECODE': '1'}
    result = subprocess.run([sys.executable, '-c', 'from vstacklens.reports.compatibility import build_compatibility_view'],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
