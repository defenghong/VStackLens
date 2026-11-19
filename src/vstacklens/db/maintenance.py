"""Explicit, local database maintenance with validated non-destructive backups."""
from __future__ import annotations

from contextlib import closing
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import threading
import time
from uuid import uuid4

LOG = logging.getLogger('vstacklens.database_maintenance')
_lock = threading.Lock()
_active_backups: set[Path] = set()
_integrity = {'status': 'not_checked', 'message': '尚未检查'}


class DatabaseBusyError(RuntimeError):
    """A UI may display this message and let the user retry later."""


def _require_space(database: Path, destination_dir: Path) -> None:
    destination_dir.mkdir(parents=True, exist_ok=True)
    size = sum(p.stat().st_size for p in (database, Path(str(database) + '-wal')) if p.is_file())
    if shutil.disk_usage(destination_dir).free < 2 * size:
        raise OSError('可用空间不足：备份或压缩数据库需要至少数据库大小两倍的剩余空间。')


def _open_readonly(path: Path):
    return sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=5)


def _finalize_snapshot(conn: sqlite3.Connection) -> None:
    """Make a SQLite snapshot self-contained before it is renamed."""
    conn.commit()
    mode = conn.execute('PRAGMA journal_mode=DELETE').fetchone()
    if not mode or str(mode[0]).lower() != 'delete':
        raise RuntimeError('无法完成数据库快照的日志合并。')


def _refuse_backup_sidecars(target: Path) -> None:
    if any(Path(str(target) + suffix).exists() for suffix in ('-wal', '-shm')):
        raise RuntimeError('已有备份可能正在使用，未覆盖；请关闭备份后重试。')


def _create_owned_file(path: Path) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)


def _discard_owned_file(path: Path) -> None:
    for suffix in ('', '-wal', '-shm'):
        Path(str(path) + suffix).unlink(missing_ok=True)


def check_integrity(database: Path) -> dict:
    path = Path(database)
    if not path.is_file():
        return {'status': 'unavailable', 'message': '数据库不存在，未进行完整性检查。'}
    try:
        with closing(_open_readonly(path)) as conn:
            rows = conn.execute('PRAGMA integrity_check').fetchall()
        if rows == [('ok',)]:
            return {'status': 'ok', 'message': '数据库完整性检查通过。'}
        return {'status': 'corrupt', 'message': '数据库完整性检查发现异常，请先检查备份。'}
    except sqlite3.Error as exc:
        LOG.error('数据库完整性检查失败 类型=%s', type(exc).__name__)
        code = getattr(exc, 'sqlite_errorcode', None)
        if isinstance(code, int) and (code & 0xff) in {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}:
            return {'status': 'corrupt', 'message': '数据库损坏或格式无效，请先检查备份。'}
        return {'status': 'unavailable', 'message': '无法完成数据库完整性检查，请查看运行日志。'}


def latest_integrity_result(database: Path | None = None) -> dict:
    with _lock:
        result = dict(_integrity)
    if database is not None and result.get('database') != str(Path(database).resolve()):
        return {'status': 'not_checked', 'message': '当前数据库尚未检查。', 'database': str(Path(database).resolve())}
    return result


def start_integrity_check(database: Path) -> threading.Thread:
    def run():
        result = check_integrity(database)
        result['database'] = str(Path(database).resolve())
        with _lock:
            _integrity.clear()
            _integrity.update(result)
        LOG.info('数据库完整性检查：%s', result['message'])
    worker = threading.Thread(target=run, name='vstacklens-db-integrity', daemon=True)
    worker.start()
    return worker


def rolling_backup(database: Path, *, timeout_seconds: float = 120.0) -> Path:
    """Atomically replace only our last backup after validating the candidate."""
    database = Path(database).resolve()
    if not database.is_file():
        raise FileNotFoundError('待备份的数据库不存在。')
    _require_space(database, database.parent)
    target = database.with_name(database.name + '.latest.bak')
    candidate = database.with_name(database.name + '.backup-' + uuid4().hex + '.tmp')
    _create_owned_file(candidate)
    deadline = time.monotonic() + timeout_seconds
    def progress(_status, _remaining, _total):
        if time.monotonic() >= deadline:
            raise TimeoutError('数据库备份超时，已保留上一次备份。')
    try:
        with closing(_open_readonly(database)) as source, closing(sqlite3.connect(candidate)) as dest:
            source.backup(dest, pages=256, progress=progress, sleep=0.05)
            _finalize_snapshot(dest)
        if check_integrity(candidate)['status'] != 'ok':
            raise RuntimeError('备份完整性校验失败，已保留上一次备份。')
        _refuse_backup_sidecars(target)
        os.replace(candidate, target)
        return target
    finally:
        _discard_owned_file(candidate)


def migration_backup(conn: sqlite3.Connection, database: Path, *, purpose: str = '') -> Path:
    """Keep one verified backup produced by this migration implementation."""
    database = Path(database).resolve()
    _require_space(database, database.parent)
    target = database.with_name(database.name + '.before-migration.bak')
    candidate = database.with_name(database.name + '.migration-' + uuid4().hex + '.tmp')
    restored = candidate.with_name(candidate.name + '.restore-verified')
    _create_owned_file(candidate)
    restored_owned = False
    try:
        with closing(sqlite3.connect(candidate)) as dest:
            conn.backup(dest)
            _finalize_snapshot(dest)
        if check_integrity(candidate)['status'] != 'ok':
            raise RuntimeError('迁移前备份校验失败，未更改数据库。')
        with closing(_open_readonly(candidate)) as verified:
            if verified.execute('PRAGMA foreign_key_check').fetchone():
                raise RuntimeError('迁移前备份引用校验失败，未更改数据库。')
        restore_backup(candidate, restored)
        restored_owned = True
        _refuse_backup_sidecars(target)
        os.replace(candidate, target)
        return target
    finally:
        if restored_owned:
            _discard_owned_file(restored)
        _discard_owned_file(candidate)


def seed_compatibility_database(source: Path, destination: Path, *, include_history: bool = True) -> Path:
    """Copy only HCL and compatibility tables from an existing local database."""
    from vstacklens.db.connection import init_db
    source, destination = Path(source).resolve(), Path(destination).absolute()
    if not source.is_file() or destination.exists():
        raise ValueError('兼容库源不存在或目标已存在。')
    _require_space(source, destination.parent)
    candidate = destination.with_name(destination.name + '.seed-' + uuid4().hex + '.tmp')
    _create_owned_file(candidate)
    init_db(candidate, force=True)
    tables = ('hcl_data_versions', 'hcl_devices', 'hcl_device_releases')
    if include_history:
        tables += ('upgrade_compat_runs', 'upgrade_compat_reports')
    try:
        with closing(sqlite3.connect(candidate, uri=True)) as conn:
            conn.execute('PRAGMA foreign_keys=ON')
            conn.execute('ATTACH DATABASE ? AS source_db', (source.as_uri() + '?mode=ro',))
            try:
                conn.execute('BEGIN')
                available = {row[0] for row in conn.execute("SELECT name FROM source_db.sqlite_master WHERE type='table'")}
                for table in tables:
                    if table not in available:
                        continue
                    source_columns = {row[1] for row in conn.execute(f'PRAGMA source_db.table_info("{table}")')}
                    destination_info = conn.execute(f'PRAGMA main.table_info("{table}")').fetchall()
                    required_missing = [r[1] for r in destination_info if r[3] and r[4] is None and not r[5] and r[1] not in source_columns]
                    if required_missing:
                        raise ValueError(f'{table} 缺少必要字段，未复制兼容性数据。')
                    columns = [r[1] for r in destination_info if r[1] in source_columns]
                    names = ','.join('"' + value.replace('"', '""') + '"' for value in columns)
                    conn.execute(f'INSERT INTO main."{table}" ({names}) SELECT {names} FROM source_db."{table}"')
                if conn.execute('PRAGMA foreign_key_check').fetchone():
                    raise ValueError('兼容性数据引用不完整，未启用副本。')
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.execute('DETACH DATABASE source_db')
            _finalize_snapshot(conn)
        os.rename(candidate, destination)
    except BaseException:
        # Do not remove the candidate here: it is quarantined for diagnosis and
        # can never be mistaken for a validated compatibility database.
        raise
    return destination


def start_rolling_backup(database: Path) -> bool:
    path = Path(database).resolve()
    with _lock:
        if path in _active_backups:
            return False
        _active_backups.add(path)
    def run():
        try:
            rolling_backup(path)
            LOG.info('巡检数据库滚动备份完成。')
        except Exception as exc:
            reason = ('备份超时' if isinstance(exc, TimeoutError) else
                      '空间不足' if isinstance(exc, OSError) and '可用空间不足' in str(exc) else
                      '请查看数据库和备份目录状态')
            LOG.error('巡检数据库滚动备份失败 类型=%s 原因=%s', type(exc).__name__,
                      reason)
        finally:
            with _lock:
                _active_backups.discard(path)
    # Non-daemon: a process exiting immediately after success must not discard
    # the in-progress backup. The SQLite progress deadline bounds shutdown.
    threading.Thread(target=run, name='vstacklens-db-backup', daemon=False).start()
    return True


def restore_backup(backup: Path, destination: Path) -> Path:
    """Restore to a new file; never overwrite a live or existing database."""
    backup, destination = Path(backup).resolve(), Path(destination).absolute()
    if check_integrity(backup)['status'] != 'ok':
        raise ValueError('备份不可用或完整性校验未通过。')
    _require_space(backup, destination.parent)
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise FileExistsError('恢复目标已存在；请指定新的文件名。') from None
    os.close(fd)
    try:
        with closing(_open_readonly(backup)) as source, closing(sqlite3.connect(destination)) as dest:
            source.backup(dest)
            _finalize_snapshot(dest)
        if check_integrity(destination)['status'] != 'ok':
            raise RuntimeError('恢复后的数据库未通过完整性校验。')
    except BaseException:
        _discard_owned_file(destination)
        raise
    return destination


def compact_database(database: Path) -> None:
    database = Path(database).resolve()
    if not database.is_file():
        raise FileNotFoundError('待压缩的数据库不存在。')
    _require_space(database, database.parent)
    try:
        with closing(sqlite3.connect(database, timeout=1)) as conn:
            conn.execute('VACUUM')
    except sqlite3.OperationalError as exc:
        from vstacklens.db.connection import is_database_locked_error
        if is_database_locked_error(exc):
            raise DatabaseBusyError('巡检正在写入，请稍后再试。') from exc
        raise


def retention_candidates(database: Path, keep: int) -> list[dict]:
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise ValueError('每个环境保留次数必须是至少 1 的整数。')
    with closing(_open_readonly(Path(database))) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""SELECT run_id, vcenter_id, run_status, created_at FROM inspection_runs
            WHERE run_status IN ('success','partial','failed','cancelled')
            ORDER BY vcenter_id, COALESCE(finished_at,updated_at,created_at) DESC, run_id DESC""").fetchall()
    seen, result = {}, []
    for row in rows:
        environment = row['vcenter_id']
        seen[environment] = seen.get(environment, 0) + 1
        if seen[environment] > keep:
            result.append(dict(row))
    return result


def apply_retention(database: Path, keep: int, *, confirmed: bool = False) -> dict:
    """No automatic deletion: require an explicit confirmation from the UI."""
    candidates = retention_candidates(database, keep)
    if not confirmed:
        return {'applied': False, 'candidates': candidates, 'deleted': [], 'failed': []}
    from vstacklens.application.inspection_service import InspectionService
    service = InspectionService()
    deleted, failed = [], []
    for row in candidates:
        outcome = service.delete_inspection_run(Path(database), row['run_id'], delete_report_files=False)
        (deleted if outcome.deleted else failed).append(row['run_id'])
    return {'applied': True, 'candidates': candidates, 'deleted': deleted, 'failed': failed}
