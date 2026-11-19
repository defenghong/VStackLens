"""Portable HCL-only data packages; import always writes a new database."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import zipfile

from vstacklens.application.artifact_safety import credential_reasons
from vstacklens.db.maintenance import _require_space, check_integrity, seed_compatibility_database

_TABLES = ('hcl_data_versions', 'hcl_devices', 'hcl_device_releases')
_MAX_DATABASE_BYTES = 2 * 1024 * 1024 * 1024


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def _validate_source(path: Path) -> dict:
    if check_integrity(path)['status'] != 'ok':
        raise ValueError('兼容性数据包的数据库校验失败。')
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if not set(_TABLES) <= names:
            raise ValueError('兼容性数据包缺少必要数据表。')
        for name in names - set(_TABLES):
            quoted = name.replace('"', '""')
            if conn.execute(f'SELECT 1 FROM "{quoted}" LIMIT 1').fetchone():
                raise ValueError('兼容性数据包含非 HCL 表，拒绝导入或导出。')
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type IN ('view','trigger') LIMIT 1").fetchone():
            raise ValueError('兼容性数据包含不支持的视图或触发器。')
        if conn.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('兼容性数据引用不完整。')
        counts = {name: conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0] for name in _TABLES}
        if not counts['hcl_data_versions']:
            raise ValueError('没有可导出的兼容性数据版本。')
        for table in _TABLES:
            for row in conn.execute(f'SELECT * FROM "{table}"'):
                if any(credential_reasons(value) for value in row if isinstance(value, str)):
                    raise ValueError('兼容性数据包含敏感字段，未生成数据包。')
    return counts


def export_hcl_package(database: Path, destination: Path) -> dict:
    source, destination = Path(database), Path(destination)
    if destination.exists():
        raise FileExistsError('兼容性数据包目标已存在。')
    destination.parent.mkdir(parents=True, exist_ok=True)
    _require_space(source, destination.parent)
    with tempfile.TemporaryDirectory(prefix='.hcl-export-', dir=destination.parent) as directory:
        root = Path(directory)
        snapshot = seed_compatibility_database(source, root / 'hcl.sqlite', include_history=False)
        # A source URL is metadata, not a licence or credential export surface.
        with closing(sqlite3.connect(snapshot)) as conn, conn:
            conn.execute("UPDATE hcl_data_versions SET source_url='compatibility-data-package'")
        counts = _validate_source(snapshot)
        manifest = {'format': 'vstacklens-hcl-package/1', 'sha256': _sha(snapshot), 'counts': counts}
        candidate = root / 'package.zip'
        with zipfile.ZipFile(candidate, 'w', compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
            archive.writestr('manifest.json', json.dumps(manifest, ensure_ascii=False))
            archive.write(snapshot, 'hcl.sqlite')
        with zipfile.ZipFile(candidate) as archive:
            if archive.testzip() is not None:
                raise ValueError('兼容性数据包完整性校验失败。')
        os.rename(candidate, destination)
    return {'path': str(destination), 'counts': counts, 'sha256': manifest['sha256']}


def import_hcl_package(package: Path, destination: Path, *, base_database: Path | None = None) -> dict:
    """Import into a new database, leaving the active database untouched.

    When provided, base_database is copied before appending package HCL rows.
    The UI can offer activation only after all users of the old database close.
    """
    package, destination = Path(package), Path(destination)
    if destination.exists():
        raise FileExistsError('导入目标已存在，拒绝覆盖。')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(package) as archive:
        infos = archive.infolist()
        if len(infos) != 2 or {info.filename for info in infos} != {'manifest.json', 'hcl.sqlite'}:
            raise ValueError('兼容性数据包内容不符合预期。')
        info = archive.getinfo('hcl.sqlite')
        if info.file_size > _MAX_DATABASE_BYTES or archive.getinfo('manifest.json').file_size > 65536:
            raise ValueError('兼容性数据包超过允许大小。')
        if shutil.disk_usage(destination.parent).free < 2 * info.file_size:
            raise OSError('可用空间不足：导入需要至少数据大小两倍的剩余空间。')
        manifest = json.loads(archive.read('manifest.json').decode('utf-8'))
        if manifest.get('format') != 'vstacklens-hcl-package/1':
            raise ValueError('不支持此兼容性数据包版本。')
        with tempfile.TemporaryDirectory(prefix='.hcl-import-', dir=destination.parent) as directory:
            root = Path(directory)
            extracted = root / 'hcl.sqlite'
            with archive.open(info) as src, extracted.open('xb') as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
            if _sha(extracted) != manifest.get('sha256'):
                raise ValueError('兼容性数据包哈希不匹配。')
            counts = _validate_source(extracted)
            if counts != manifest.get('counts'):
                raise ValueError('兼容性数据包的记录数量不匹配。')
            candidate = root / 'merged.sqlite'
            if base_database is None:
                shutil.copyfile(extracted, candidate)
            else:
                from vstacklens.application.upgrade_compat_service import UpgradeCompatService
                UpgradeCompatService._copy_database(Path(base_database), candidate)
                with closing(sqlite3.connect(candidate, uri=True)) as conn:
                    conn.execute('PRAGMA foreign_keys=ON')
                    conn.execute('ATTACH DATABASE ? AS imported', (extracted.resolve().as_uri() + '?mode=ro',))
                    try:
                        conn.execute('BEGIN')
                        for table in _TABLES:
                            conn.execute(f'INSERT INTO main."{table}" SELECT * FROM imported."{table}"')
                        if conn.execute('PRAGMA foreign_key_check').fetchone():
                            raise ValueError('导入后兼容性数据引用不完整。')
                        conn.commit()
                    except BaseException:
                        conn.rollback()
                        raise
                    finally:
                        conn.execute('DETACH DATABASE imported')
                    from vstacklens.db.maintenance import _finalize_snapshot
                    _finalize_snapshot(conn)
            if check_integrity(candidate)['status'] != 'ok':
                raise ValueError('导入结果未通过完整性校验。')
            os.rename(candidate, destination)
    return {'path': str(destination), 'counts': counts, 'base_preserved': base_database is not None}
