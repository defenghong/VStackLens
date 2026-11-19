"""Offline concurrency checks for inspection report generation."""
import sqlite3
from contextlib import closing

from test_standard_progress_completion import synthetic_run


def test_other_writer_can_commit_during_context_and_report_work(synthetic_run, monkeypatch):
    from vstacklens.application import inspection_runner as module

    state = synthetic_run
    checked = []

    def concurrent_write(phase):
        with closing(sqlite3.connect(state.request.db_path, timeout=0)) as other, other:
            other.execute('CREATE TABLE IF NOT EXISTS runtime_concurrent_test (phase TEXT)')
            other.execute('INSERT INTO runtime_concurrent_test VALUES (?)', (phase,))
            if phase == 'scanning_reports':
                rows = other.execute('SELECT report_status FROM reports').fetchall()
                assert rows and all(row[0] != 'success' for row in rows)
        checked.append(phase)

    original = module.ReportContextBuilder.build

    def build(builder, *args, **kwargs):
        concurrent_write('context')
        return original(builder, *args, **kwargs)

    monkeypatch.setattr(module.ReportContextBuilder, 'build', build)

    def progress(stage, percent):
        state.events.append((stage, percent))
        if stage in {'prechecking', 'collecting_environment', 'reporting', 'reporting_json',
                     'reporting_word', 'reporting_pdf', 'scanning_reports'}:
            concurrent_write(stage)

    result = state.runner.run_vcenter(state.request, progress)
    assert {'prechecking', 'collecting_environment', 'context', 'reporting', 'reporting_json',
            'reporting_word', 'reporting_pdf', 'scanning_reports'} <= set(checked)
    with closing(sqlite3.connect(state.request.db_path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM reports WHERE report_status='pending'").fetchone()[0] == 0
        assert conn.execute("SELECT run_status FROM inspection_runs WHERE run_id=?", (result.run_id,)).fetchone()[0] == 'success'


def test_cache_automatic_maintenance_is_rate_limited(monkeypatch, tmp_path):
    from vstacklens.application import caliber_cache, paths

    monkeypatch.setattr(paths, 'app_data_dir', lambda: tmp_path)
    calls = []
    monkeypatch.setattr(caliber_cache, 'enforce_disk_cache_limit', lambda: calls.append(1))
    for _ in range(20):
        caliber_cache._schedule_cache_maintenance(interval_seconds=60)
    assert len(calls) == 1
    marker = tmp_path / 'cache' / 'caliber' / '.maintenance-timestamp'
    import os
    os.utime(marker, (1, 1))
    caliber_cache._schedule_cache_maintenance(interval_seconds=60)
    assert len(calls) == 2


def test_cache_writer_enforces_cap_once_after_a_burst(monkeypatch):
    from vstacklens.application import caliber_cache
    import vstacklens.crash_diagnostics
    monkeypatch.setattr(vstacklens.crash_diagnostics, 'enable_crash_diagnostics', lambda **_: None)
    writes, scans = [], []
    monkeypatch.setattr(caliber_cache, 'write_serialized_disk_cache',
                        lambda *entry, **kw: writes.append(kw['automatic_maintenance']) or True)
    monkeypatch.setattr(caliber_cache, 'enforce_disk_cache_limit', lambda: scans.append(1))
    class Receiver:
        def __init__(self):
            self.entries = iter([(1,), (2,), (3,), None])
        def recv(self):
            return next(self.entries)
        def close(self):
            pass
    caliber_cache.cache_writer_process(Receiver())
    assert writes == [False, False, False] and scans == [1]


def test_ui_write_lock_reports_chinese_error_quickly(tmp_path):
    import time
    import pytest
    from vstacklens.application.environment_archive import save_archive
    from vstacklens.db.connection import init_db
    from vstacklens.db.maintenance import DatabaseBusyError

    path = tmp_path / 'locked.db'
    init_db(path)
    with closing(sqlite3.connect(path)) as lock:
        lock.execute('BEGIN IMMEDIATE')
        start = time.monotonic()
        with pytest.raises(DatabaseBusyError, match='巡检正在写入'):
            save_archive(path, name='环境', address='offline.invalid', customer_name='客户')
        assert time.monotonic() - start < 3
        lock.rollback()
