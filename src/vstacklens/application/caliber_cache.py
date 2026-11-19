"""Run-scoped cache validation for read-only historical projections.

No database schema or customer data is changed. A fingerprint covers the
same saved rows read by ReportContextBuilder, including exceptions and rule
definitions, plus the actual internal snapshot files when present.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
import stat
from functools import lru_cache
from contextlib import closing
from dataclasses import dataclass
import pickle
from typing import Any

from vstacklens.reports import customer_caliber


def rule_file_state() -> tuple:
    """Fresh metadata, including names, without opening any rule file."""
    from vstacklens.resources import bundled_builtin_rulepack_path
    root = bundled_builtin_rulepack_path().resolve()
    files = []
    def visit(directory):
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    visit(entry.path)
                elif entry.is_file():
                    info = entry.stat()
                    files.append((Path(entry.path).relative_to(root).as_posix(), info.st_size, info.st_mtime_ns))
    visit(root)
    return str(root), tuple(sorted(files))


@lru_cache(maxsize=8)
def _version_digest(version: str, projection_version: str, files: tuple) -> tuple[str, str, str]:
    root = Path(files[0])
    digest = hashlib.sha256(b'rulepack-bytes-v1\0')
    for name, _size, _mtime in files[1]:
        path = root / name
        relative = name.encode('utf-8')
        content = path.read_bytes()
        digest.update(len(relative).to_bytes(8,'big')); digest.update(relative)
        digest.update(len(content).to_bytes(8,'big')); digest.update(content)
    return version, projection_version, digest.hexdigest()


def caliber_version() -> tuple[str, str, str]:
    return _version_digest(customer_caliber.VERSION, customer_caliber.APPROVED_PROJECTION_VERSION, rule_file_state())


def snapshot_metadata(paths) -> tuple[tuple[Any, ...], ...]:
    """Batch fresh sibling metadata; never open or hash snapshot contents."""
    values = tuple(str(value or '.') for value in paths)
    groups = {}
    for value in values:
        parent, name = os.path.split(value)
        groups.setdefault(parent or '.', {})[name] = value
    found = {}
    for parent, names in groups.items():
        if len(names) >= 8:
            try:
                with os.scandir(parent) as entries:
                    for entry in entries:
                        value = names.get(entry.name)
                        if value is not None:
                            try:
                                found[value] = entry.stat()
                            except (FileNotFoundError, NotADirectoryError):
                                found[value] = None
            except (FileNotFoundError, NotADirectoryError):
                pass
        for value in names.values():
            if value not in found:
                try:
                    found[value] = os.stat(value)
                except (FileNotFoundError, NotADirectoryError):
                    found[value] = None
    return tuple((value, info.st_size, info.st_mtime_ns) if info is not None and stat.S_ISREG(info.st_mode)
                 else (value, 'missing') for value in values for info in (found[value],))


def snapshot_state(db: Path, run_id: str) -> tuple[tuple[Any, ...], ...]:
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        rows = conn.execute("SELECT file_path FROM reports WHERE run_id=? AND report_type='json' AND report_status='success' ORDER BY rowid", (run_id,)).fetchall()
    return snapshot_metadata([row[0] for row in rows])


_FINGERPRINT_QUERIES = (
        'SELECT * FROM inspection_runs WHERE run_id=? ORDER BY rowid',
        '''SELECT c.*,s.*,v.* FROM inspection_runs r
           JOIN customers c ON c.customer_id=r.customer_id JOIN sites s ON s.site_id=r.site_id
           JOIN vcenters v ON v.vcenter_id=r.vcenter_id WHERE r.run_id=?''',
        'SELECT * FROM inventory_objects WHERE run_id=? ORDER BY rowid',
        'SELECT * FROM rule_results WHERE run_id=? ORDER BY rowid',
        '''SELECT f.* FROM findings f WHERE f.latest_result_id IN
           (SELECT result_id FROM rule_results WHERE run_id=?) ORDER BY f.rowid''',
        '''SELECT r.* FROM rules r WHERE r.rule_id IN
           (SELECT rr.rule_id FROM rule_results rr WHERE rr.run_id=?) ORDER BY r.rowid''',
        'SELECT * FROM reports WHERE run_id=? ORDER BY rowid',
        'SELECT * FROM inventory_snapshots WHERE run_id=? ORDER BY rowid',
)


def run_fingerprint(db: Path, run_id: str, snapshots: tuple[tuple[Any, ...], ...]) -> str:
    digest = hashlib.sha256()
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.execute('BEGIN')
        for query in _FINGERPRINT_QUERIES:
            digest.update(query.encode('utf-8'))
            for row in conn.execute(query, (run_id,)):
                digest.update(json.dumps(row, ensure_ascii=False, separators=(',', ':'), default=str).encode('utf-8'))
                digest.update(b'\n')
    for state in snapshots:
        digest.update(json.dumps(state, ensure_ascii=False, default=str).encode('utf-8'))
    return digest.hexdigest()


def run_fingerprints(db: Path, snapshots_by_run: dict[str, tuple]) -> dict[str, str]:
    """Full row proofs for exactly the requested tasks, in one read transaction."""
    digests = {run: hashlib.sha256() for run in snapshots_by_run}
    if not digests:
        return {}
    ids = tuple(digests)
    placeholders = ','.join('?' for _ in ids)
    def prefix(index):
        for digest in digests.values():
            digest.update(_FINGERPRINT_QUERIES[index].encode('utf-8'))
    def add(run, row):
        digests[run].update(json.dumps(row, ensure_ascii=False, separators=(',', ':'), default=str).encode('utf-8'))
        digests[run].update(b'\n')
    with closing(sqlite3.connect(Path(db).resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        conn.execute('PRAGMA temp_store=MEMORY')
        conn.execute('PRAGMA query_only=ON')
        conn.execute('BEGIN')
        prefix(0)
        cursor = conn.execute(f'SELECT * FROM inspection_runs WHERE run_id IN ({placeholders}) ORDER BY rowid', ids)
        columns = [column[0] for column in cursor.description]
        for row in cursor:
            add(row[columns.index('run_id')], row)
        prefix(1)
        for row in conn.execute(f"""SELECT r.run_id,c.*,s.*,v.* FROM inspection_runs r
                JOIN customers c ON c.customer_id=r.customer_id JOIN sites s ON s.site_id=r.site_id
                JOIN vcenters v ON v.vcenter_id=r.vcenter_id WHERE r.run_id IN ({placeholders}) ORDER BY r.rowid""", ids):
            add(row[0], row[1:])
        rule_runs = {}
        for index, table in ((2,'inventory_objects'), (3,'rule_results')):
            prefix(index)
            cursor = conn.execute(f'SELECT * FROM {table} WHERE run_id IN ({placeholders}) ORDER BY rowid', ids)
            columns = [column[0] for column in cursor.description]
            run_column = columns.index('run_id')
            for row in cursor:
                add(row[run_column], row)
                if index==3:
                    rule_runs.setdefault(row[columns.index('rule_id')],set()).add(row[run_column])
        prefix(4)
        for row in conn.execute(f"""SELECT rr.run_id,f.* FROM findings f
                JOIN rule_results rr ON rr.result_id=f.latest_result_id
                WHERE rr.run_id IN ({placeholders}) ORDER BY f.rowid""", ids):
            add(row[0], row[1:])
        prefix(5)
        cursor = conn.execute('SELECT * FROM rules ORDER BY rowid')
        rule_column = [column[0] for column in cursor.description].index('rule_id')
        for row in cursor:
            for run in rule_runs.get(row[rule_column],()):
                add(run,row)
        for index, table in ((6,'reports'), (7,'inventory_snapshots')):
            prefix(index)
            cursor = conn.execute(f'SELECT * FROM {table} WHERE run_id IN ({placeholders}) ORDER BY rowid', ids)
            run_column = [column[0] for column in cursor.description].index('run_id')
            for row in cursor:
                add(row[run_column], row)
    for run, snapshots in snapshots_by_run.items():
        for state in snapshots:
            digests[run].update(json.dumps(state, ensure_ascii=False, default=str).encode('utf-8'))
    return {run: digest.hexdigest() for run,digest in digests.items()}


_CACHE_FORMAT = 4
_CACHE_LIMIT_BYTES = 200 * 1024 * 1024
_SECRET_ASSIGNMENT = re.compile(
    r'''(?i)["']?\b(?:password|passwd|pwd|api[_-]?key|license[_-]?key|private[_-]?key|access[_-]?token|token|cookie|session|secret|authorization)\b["']?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^,\s;<>"'{}\[\]]+))''')
_SECRET_MATERIAL = re.compile(r'(?i)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\bbearer\s+[a-z0-9._\-]+|https?://[^\s/:@]+:[^\s/@]+@')
_SECRET_XML = re.compile(r'(?is)<(?:[\w.-]+:)?(?:password|passwd|pwd|api[_-]?key|access[_-]?token|token|cookie|session|secret|authorization)\b[^>]*>\s*([^<]+)')
_REDACTED = {'', 'none', 'null', '[redacted]', '[redacted_credential]', '[已隐藏]', '[敏感字段已隐藏]'}


@dataclass(frozen=True)
class CapturedCaliberPayload:
    """Private in-memory IPC data, never loaded from files or user input."""
    data: bytes


def capture_caliber_payload(value: dict) -> CapturedCaliberPayload:
    return CapturedCaliberPayload(pickle.dumps(value, protocol=5))


def _cache_directory(db: Path) -> Path:
    from vstacklens.application.paths import app_data_dir
    namespace = hashlib.sha256(str(db.resolve()).encode('utf-8')).hexdigest()[:24]
    return app_data_dir() / 'cache' / 'caliber' / namespace


def _cache_file(db: Path, run_id: str, version: tuple[str, str, str], fingerprint: str) -> Path:
    run_key = hashlib.sha256(run_id.encode('utf-8')).hexdigest()
    identity = json.dumps([run_id, version, fingerprint], ensure_ascii=False, separators=(',', ':'))
    value_key = hashlib.sha256(identity.encode('utf-8')).hexdigest()
    return _cache_directory(db) / f'{run_key}-{value_key}.json'


def snapshot_digest(snapshots: tuple[tuple[Any, ...], ...]) -> str:
    """Compact metadata for cache keys; locations remain in the private local index."""
    return hashlib.sha256(_json_value(snapshots).encode('utf-8')).hexdigest()


def _has_sensitive_content(text: str) -> bool:
    # Search literal candidates in C, then run the full credential patterns
    # only at those positions. Scanning every character with the general regex
    # held the GUI process's GIL for seconds on large historical results.
    folded = text.lower()
    fields = ('password', 'passwd', 'pwd', 'apikey', 'api_key', 'api-key',
              'licensekey', 'license_key', 'license-key', 'privatekey', 'private_key', 'private-key',
              'accesstoken', 'access_token', 'access-token', 'token', 'cookie',
              'session', 'secret', 'authorization')
    for field in fields:
        start = 0
        while (index := folded.find(field, start)) >= 0:
            position = index - 1 if index and text[index - 1] in "\"'" else index
            match = _SECRET_ASSIGNMENT.match(text, position)
            if match:
                value = next((part for part in match.groups() if part is not None), '').strip()
                if value.casefold() not in _REDACTED:
                    return True
            xml_start = folded.rfind('<', max(0, index - 80), index)
            if xml_start >= 0:
                xml_match = _SECRET_XML.match(text, xml_start)
                if xml_match and xml_match.group(1).strip().casefold() not in _REDACTED:
                    return True
            start = index + len(field)
    for marker in ('bearer', '-----begin', 'https://', 'http://'):
        start = 0
        while (index := folded.find(marker, start)) >= 0:
            if _SECRET_MATERIAL.match(text, index):
                return True
            start = index + len(marker)
    return False


def _json_value(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _verified_disk_cache(db: Path, run_id: str, version: tuple[str, str, str], fingerprint: str):
    path = _cache_file(db, run_id, version, fingerprint)
    try:
        # A malformed, edited, stale, or partial file is never a cache hit.
        content = path.read_bytes()
        header_bytes, separator, value_tail = content.partition(b',"__caliber_payload__":')
        if not separator or not value_tail.endswith(b'}'):
            return None
        header = json.loads(header_bytes + b'}')
        if (not isinstance(header, dict) or header.get('format') != _CACHE_FORMAT or header.get('run_id') != run_id
                or header.get('version') != list(version) or header.get('fingerprint') != fingerprint):
            return None
        summary = header.get('summary')
        if not isinstance(summary, dict) or hashlib.sha256(_json_value(summary).encode('utf-8')).hexdigest() != header.get('summary_sha256'):
            return None
        value_bytes = value_tail[:-1]
        if hashlib.sha256(value_bytes).hexdigest() != header.get('sha256'):
            return None
        try:
            os.utime(path, None)
        except OSError:
            pass
        return value_bytes, summary
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def read_disk_cache(db: Path, run_id: str, version: tuple[str, str, str], fingerprint: str) -> dict | None:
    checked = _verified_disk_cache(db, run_id, version, fingerprint)
    if checked is None:
        return None
    try:
        value = json.loads(checked[0])
        return value if isinstance(value, dict) else None
    except (ValueError, TypeError, RecursionError):
        return None


def read_disk_cache_summary(db: Path, run_id: str, version: tuple[str, str, str], fingerprint: str) -> dict | None:
    try:
        path = _cache_file(db, run_id, version, fingerprint).with_suffix('.summary')
        if path.stat().st_size > 2 * 1024 * 1024:
            return None
        envelope = json.loads(path.read_text(encoding='utf-8'))
        payload = envelope['payload']
        if (payload.get('format') != _CACHE_FORMAT or payload.get('run_id') != run_id
                or payload.get('version') != list(version) or payload.get('fingerprint') != fingerprint
                or envelope.get('sha256') != hashlib.sha256(_json_value(payload).encode('utf-8')).hexdigest()):
            return None
        summary = payload.get('summary')
        return summary if isinstance(summary, dict) else None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def _atomic_cache_write(path: Path, content: bytes) -> None:
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='wb', prefix='.caliber-', suffix='.tmp', dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_disk_cache(db: Path, run_id: str, version: tuple[str, str, str], fingerprint: str, value: dict) -> bool:
    try:
        serialized = _json_value(value)
    except (ValueError, TypeError, RecursionError):
        return False
    return write_serialized_disk_cache(db, run_id, version, fingerprint, serialized, customer_caliber.public_summary(value))


def write_serialized_disk_cache(db: Path, run_id: str, version: tuple[str, str, str], fingerprint: str,
                                serialized: str, summary: dict | None = None, *, automatic_maintenance: bool = True) -> bool:
    temporary = None
    try:
        if isinstance(serialized, CapturedCaliberPayload):
            serialized = _json_value(pickle.loads(serialized.data))
        if _has_sensitive_content(serialized):
            return False
        if summary is None:
            summary = customer_caliber.public_summary(json.loads(serialized))
        value_bytes = serialized.encode('utf-8')
        header = {'format': _CACHE_FORMAT, 'run_id': run_id, 'version': version, 'fingerprint': fingerprint,
                  'sha256': hashlib.sha256(value_bytes).hexdigest(), 'summary': summary,
                  'summary_sha256': hashlib.sha256(_json_value(summary).encode('utf-8')).hexdigest()}
        content = _json_value(header).encode('utf-8')[:-1] + b',"__caliber_payload__":' + value_bytes + b'}'
        path = _cache_file(db, run_id, version, fingerprint)
        if len(content) <= _CACHE_LIMIT_BYTES:
            _atomic_cache_write(path, content)
        summary_payload = {'format': _CACHE_FORMAT, 'run_id': run_id, 'version': version,
                           'fingerprint': fingerprint, 'summary': summary}
        summary_envelope = {'payload': summary_payload,
                            'sha256': hashlib.sha256(_json_value(summary_payload).encode('utf-8')).hexdigest()}
        _atomic_cache_write(path.with_suffix('.summary'), _json_value(summary_envelope).encode('utf-8'))
        if automatic_maintenance:
            _schedule_cache_maintenance()
        return True
    except (OSError, ValueError, TypeError, RecursionError):
        return False
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def cache_writer_process(receiver) -> None:
    """Consume in-memory cache candidates in a separate process, never widgets."""
    from vstacklens.crash_diagnostics import enable_crash_diagnostics
    enable_crash_diagnostics(child=True)
    wrote = False
    try:
        while True:
            try:
                entry = receiver.recv()
            except EOFError:
                return
            if entry is None:
                return
            wrote = write_serialized_disk_cache(*entry, automatic_maintenance=False) or wrote
    finally:
        receiver.close()
        if wrote:
            # A burst of writes enforces the size cap once when the owned child
            # drains, rather than scanning the entire tree for every entry.
            enforce_disk_cache_limit()


def prune_disk_cache(db: Path, live_run_ids: set[str], *, limit_bytes: int = _CACHE_LIMIT_BYTES) -> None:
    """Remove dead runs in this DB and enforce a global least-recently-used cap."""
    directory = _cache_directory(db)
    live_keys = {hashlib.sha256(run_id.encode('utf-8')).hexdigest() for run_id in live_run_ids}
    try:
        for path in (*directory.glob('*.json'), *directory.glob('*.summary')):
            if path.name == '_fingerprints.json':
                continue
            if path.name.split('-', 1)[0] not in live_keys:
                path.unlink(missing_ok=True)
        enforce_disk_cache_limit(limit_bytes=limit_bytes)
    except OSError:
        # A cache maintenance error cannot prevent historical data from loading.
        return


def enforce_disk_cache_limit(*, limit_bytes: int = _CACHE_LIMIT_BYTES) -> None:
    from vstacklens.application.paths import app_data_dir
    root = app_data_dir() / 'cache' / 'caliber'
    entries = []
    try:
        for path in root.glob('*/*.json'):
            if path.name == '_fingerprints.json':
                continue
            try:
                stat = path.stat()
                entries.append((stat.st_mtime_ns, stat.st_size, path))
            except OSError:
                continue
        size = sum(entry[1] for entry in entries)
        for _mtime, file_size, path in sorted(entries):
            if size <= limit_bytes:
                break
            try:
                path.unlink(missing_ok=True)
                size -= file_size
            except OSError:
                continue
    except OSError:
        return


def _schedule_cache_maintenance(*, interval_seconds: float = 60.0) -> None:
    """Rate-limit automatic whole-cache scans across separate writer processes.

    The marker contains no customer data. Explicit pruning still enforces its
    limit immediately; failed/crashed maintenance is retried after the interval.
    """
    from vstacklens.application.paths import app_data_dir
    root = app_data_dir() / 'cache' / 'caliber'
    marker = root / '.maintenance-timestamp'
    try:
        root.mkdir(parents=True, exist_ok=True)
        now = time.time()
        try:
            age = now - marker.stat().st_mtime
            # Filesystem timestamps can slightly lead the wall clock. Treat
            # bounded skew as recent, but replace a substantially future
            # marker so a clock rollback cannot suppress maintenance forever.
            if -1.0 <= age < interval_seconds:
                return
            marker.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
        try:
            with marker.open('x', encoding='ascii'):
                pass
        except FileExistsError:
            return
        enforce_disk_cache_limit()
    except OSError:
        # A failed accounting marker must not prevent saving a valid cache.
        return
