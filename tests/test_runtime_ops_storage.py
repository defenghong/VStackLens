"""Exercise DPAPI and SQLite maintenance using isolated synthetic data."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from vstacklens.application.inspection_service import DesktopInspectionConfig, InspectionService, ModelConfigProfile
from vstacklens.db.maintenance import (check_integrity, rolling_backup, restore_backup, compact_database,
                                      seed_compatibility_database, retention_candidates, apply_retention)


def test_secret_is_protected_and_legacy_config_is_migrated(tmp_path):
    path = tmp_path / 'desktop.json'
    service = InspectionService(config_path=path)
    secret = 'SYNTHETIC-test-secret'
    service.save_config(DesktopInspectionConfig(model_config_profiles=[ModelConfigProfile(api_key=secret)]))
    text = path.read_text(encoding='utf-8')
    assert secret not in text
    assert service.load_config().model_config_profiles[0].api_key == secret
    payload = json.loads(text)
    profile = payload['model_config_profiles'][0]
    profile.pop('api_key_protected')
    profile['api_key'] = secret
    path.write_text(json.dumps(payload), encoding='utf-8')
    assert service.load_config().model_config_profiles[0].api_key == secret
    migrated = path.read_text(encoding='utf-8')
    assert secret not in migrated and 'api_key_protected' in migrated


def test_failed_secret_migration_keeps_original(tmp_path, monkeypatch):
    import vstacklens.application.secret_storage as storage
    path = tmp_path / 'desktop.json'
    original = json.dumps({'model_config_profiles': [{'api_key': 'synthetic'}]})
    path.write_text(original, encoding='utf-8')
    def fail(value):
        raise storage.SecretProtectionError('失败')
    monkeypatch.setattr(storage, 'protect_secret', fail)
    profile = InspectionService(config_path=path).load_config().model_config_profiles[0]
    assert profile.api_key == ''
    assert profile.api_key_needs_reentry
    assert path.read_text(encoding='utf-8') == original


def test_backup_restore_and_compact_preserve_data(tmp_path):
    database = tmp_path / 'source.db'
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute('CREATE TABLE sample (value TEXT)')
        conn.execute("INSERT INTO sample VALUES ('hello')")
    backup = rolling_backup(database)
    assert check_integrity(backup)['status'] == 'ok'
    restored = restore_backup(backup, tmp_path / 'restored.db')
    with closing(sqlite3.connect(restored)) as conn:
        assert conn.execute('SELECT value FROM sample').fetchone()[0] == 'hello'
    with pytest.raises(FileExistsError):
        restore_backup(backup, restored)
    compact_database(restored)
    assert check_integrity(restored)['status'] == 'ok'
    corrupt = tmp_path / 'corrupt.db'
    corrupt.write_bytes(b'not a sqlite database')
    assert check_integrity(corrupt)['status'] == 'corrupt'


def test_backup_refuses_low_space_without_replacing_previous(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from vstacklens.db import maintenance
    database = tmp_path / 'source.db'
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute('CREATE TABLE sample (value TEXT)')
    backup = rolling_backup(database)
    before = backup.read_bytes()
    monkeypatch.setattr(maintenance.shutil, 'disk_usage', lambda _: SimpleNamespace(free=0))
    with pytest.raises(OSError, match='可用空间不足'):
        rolling_backup(database)
    assert backup.read_bytes() == before


def test_backup_never_overwrites_when_previous_backup_has_sidecars(tmp_path):
    database = tmp_path / 'source.db'
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute('CREATE TABLE sample (value TEXT)')
    backup = rolling_backup(database)
    before = backup.read_bytes()
    sidecar = Path(str(backup) + '-wal')
    sidecar.write_bytes(b'synthetic occupied sidecar')
    with pytest.raises(RuntimeError, match='已有备份可能正在使用'):
        rolling_backup(database)
    assert backup.read_bytes() == before and sidecar.read_bytes() == b'synthetic occupied sidecar'


def test_backup_timeout_preserves_previous_backup(tmp_path):
    database = tmp_path / 'source.db'
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute('CREATE TABLE sample (value TEXT)')
    backup = rolling_backup(database)
    before = backup.read_bytes()
    with pytest.raises(TimeoutError, match='超时'):
        rolling_backup(database, timeout_seconds=0)
    assert backup.read_bytes() == before


def test_success_backup_survives_immediate_process_exit(tmp_path):
    import os
    import subprocess
    import sys
    database = tmp_path / 'exit.db'
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute('CREATE TABLE sample (value TEXT)')
        conn.execute("INSERT INTO sample VALUES ('complete')")
    code = '''
import sys, time
from pathlib import Path
import vstacklens.db.maintenance as m
original = m.rolling_backup
def slow(path):
    time.sleep(.5)
    return original(path)
m.rolling_backup = slow
assert m.start_rolling_backup(Path(sys.argv[1]))
'''
    result = subprocess.run([sys.executable, '-c', code, str(database)], env=os.environ.copy(),
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    backup = Path(str(database) + '.latest.bak')
    assert backup.is_file() and check_integrity(backup)['status'] == 'ok'
    assert not list(tmp_path.glob('*.backup-*.tmp'))


def test_compatibility_seed_does_not_copy_customer_records(tmp_path):
    from vstacklens.db.connection import init_db, connect
    from vstacklens.db.repositories import ensure_default_scope
    source, target = tmp_path / 'source.db', tmp_path / 'compat.db'
    init_db(source)
    with closing(connect(source)) as conn, conn:
        ensure_default_scope(conn, 'synthetic.invalid', customer_name='synthetic-customer')
        conn.execute("""INSERT INTO hcl_data_versions
            (data_version_id,source_url,downloaded_at,total_count,checksum_sha256,created_at,source)
            VALUES ('fixture','offline','2026-01-01',1,'hash','2026-01-01','vcg')""")
    seed_compatibility_database(source, target)
    with closing(sqlite3.connect(target)) as conn:
        assert conn.execute('SELECT COUNT(*) FROM customers').fetchone()[0] == 0
        assert conn.execute('SELECT data_version_id FROM hcl_data_versions').fetchone()[0] == 'fixture'
    with closing(sqlite3.connect(source)) as conn:
        assert conn.execute('SELECT COUNT(*) FROM customers').fetchone()[0] == 1
    from vstacklens.hcl.package import export_hcl_package, import_hcl_package
    package = tmp_path / 'compatibility.zip'
    info = export_hcl_package(source, package)
    assert info['counts']['hcl_data_versions'] == 1
    restored = tmp_path / 'imported.db'
    import_hcl_package(package, restored)
    with closing(sqlite3.connect(restored)) as conn:
        assert conn.execute('SELECT COUNT(*) FROM customers').fetchone()[0] == 0
        assert conn.execute('SELECT data_version_id FROM hcl_data_versions').fetchone()[0] == 'fixture'


def test_retention_requires_confirmation_and_detaches_integrated_reference(tmp_path):
    from vstacklens.db.connection import init_db, connect
    from vstacklens.db.repositories import ensure_default_scope, insert_run, update_run
    database = tmp_path / 'main.db'
    init_db(database)
    with closing(connect(database)) as conn, conn:
        customer, site, center = ensure_default_scope(conn, 'synthetic.invalid')
        old = insert_run(conn, customer, site, center, 'manual')
        update_run(conn, old, 'success', 'success', 100)
        conn.execute("UPDATE inspection_runs SET updated_at='2026-01-01' WHERE run_id=?", (old,))
        new = insert_run(conn, customer, site, center, 'manual')
        update_run(conn, new, 'success', 'success', 100)
        conn.execute("UPDATE inspection_runs SET updated_at='2026-01-02' WHERE run_id=?", (new,))
        conn.execute('CREATE TABLE integrated_target_runs (legacy_run_id TEXT REFERENCES inspection_runs(run_id))')
        conn.execute('INSERT INTO integrated_target_runs VALUES (?)', (old,))
    assert [x['run_id'] for x in retention_candidates(database, 1)] == [old]
    assert not apply_retention(database, 1)['applied']
    result = apply_retention(database, 1, confirmed=True)
    assert result['deleted'] == [old] and result['failed'] == []
    with closing(sqlite3.connect(database)) as conn:
        assert conn.execute('SELECT legacy_run_id FROM integrated_target_runs').fetchone() == (None,)
        assert conn.execute('SELECT run_id FROM inspection_runs').fetchone() == (new,)


def test_cleanup_requires_two_confirmations_and_unchanged_manifest(tmp_path, monkeypatch):
    from vstacklens.application import local_data_cleanup as cleanup, single_instance
    root = tmp_path / 'VStackLens'
    (root / 'data').mkdir(parents=True)
    (root / 'config').mkdir()
    (root / 'data' / 'owned.db').write_text('synthetic database', encoding='utf-8')
    (root / 'config' / 'desktop_config.json').write_text('{}', encoding='utf-8')
    (root / 'config' / 'auth_state.json').write_text('keep account', encoding='utf-8')
    outside = tmp_path / 'outside.txt'
    outside.write_text('keep', encoding='utf-8')
    monkeypatch.setattr(cleanup, 'app_data_dir', lambda: root)
    monkeypatch.setattr(cleanup, '_assert_no_running_desktop', lambda: None)
    class Guard:
        primary = True
        def close(self):
            pass
    monkeypatch.setattr(single_instance, 'WindowsSingleInstance', Guard)
    plan = cleanup.plan_local_data_cleanup()
    with pytest.raises(ValueError, match='两次'):
        cleanup.clear_local_customer_data(plan, first_confirmation=True)
    (root / 'data' / 'owned.db').write_text('edited after confirmation', encoding='utf-8')
    with pytest.raises(RuntimeError, match='清单已变化'):
        cleanup.clear_local_customer_data(plan, first_confirmation=True, second_confirmation=True)
    result = cleanup.clear_local_customer_data(cleanup.plan_local_data_cleanup(), first_confirmation=True, second_confirmation=True)
    assert result['cleared'] and not (root / 'data').exists()
    assert (root / 'config' / 'auth_state.json').read_text(encoding='utf-8') == 'keep account'
    assert outside.read_text(encoding='utf-8') == 'keep'


def test_cleanup_refuses_when_older_desktop_is_running(tmp_path, monkeypatch):
    from vstacklens.application import local_data_cleanup as cleanup, single_instance
    root = tmp_path / 'VStackLens'
    (root / 'data').mkdir(parents=True)
    data = root / 'data' / 'owned.db'
    data.write_text('preserve', encoding='utf-8')
    monkeypatch.setattr(cleanup, 'app_data_dir', lambda: root)
    class Guard:
        primary = True
        def close(self): pass
    monkeypatch.setattr(single_instance, 'WindowsSingleInstance', Guard)
    def running():
        raise RuntimeError('VStackLens 仍在运行，请关闭程序后再清理。')
    monkeypatch.setattr(cleanup, '_assert_no_running_desktop', running)
    with pytest.raises(RuntimeError, match='仍在运行'):
        cleanup.clear_local_customer_data(cleanup.plan_local_data_cleanup(), first_confirmation=True, second_confirmation=True)
    assert data.read_text(encoding='utf-8') == 'preserve'
