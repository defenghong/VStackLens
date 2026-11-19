"""Three-level source proofs, under the application's append/delete invariant.

This local cache is not an anti-tampering system. The program is the only DB
and snapshot writer; large captured tables are never updated/replaced in place.
No persistent database schema, trigger, or index is created here.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from time import perf_counter

from vstacklens.application import caliber_cache as cache
from vstacklens.reports import customer_caliber

FORMAT = 2
LARGE_TABLES = ('rule_results', 'inventory_objects', 'inventory_snapshots')


def database_state(db: Path) -> tuple:
    result = []
    for index, path in enumerate((db, Path(str(db)+'-wal'))):
        try:
            info = path.stat()
        except FileNotFoundError:
            if not index:
                raise
            result.append((0, 0))
            continue
        result.append((0, 0) if index and not info.st_size else (info.st_size, info.st_mtime_ns))
    return tuple(result)


def _freeze(value):
    return tuple(_freeze(item) for item in value) if isinstance(value, (tuple,list)) else value


def read_fingerprint_index(db: Path) -> dict:
    try:
        path = cache._cache_directory(db)/'_fingerprints.json'
        if path.stat().st_size > 5*1024*1024:
            return {}
        envelope = json.loads(path.read_text(encoding='utf-8'))
        payload = envelope['payload']
        if (payload.get('format') != FORMAT or not isinstance(payload.get('runs'), dict)
                or envelope.get('sha256') != hashlib.sha256(cache._json_value(payload).encode()).hexdigest()):
            return {}
        if not all(isinstance(entry,dict) and isinstance(entry.get('paths'),list)
                   and isinstance(entry.get('snapshots'),str) for entry in payload['runs'].values()):
            return {}
        payload['database_state'] = _freeze(payload['database_state'])
        payload['rule_state'] = _freeze(payload['rule_state'])
        return payload
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        return {}


def write_fingerprint_index(db: Path, payload: dict) -> bool:
    temporary = None
    try:
        directory = cache._cache_directory(db)
        directory.mkdir(parents=True,exist_ok=True)
        envelope = {'payload':payload,'sha256':hashlib.sha256(cache._json_value(payload).encode()).hexdigest()}
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',prefix='.index-',suffix='.tmp',dir=directory,delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(cache._json_value(envelope));stream.flush();os.fsync(stream.fileno())
        os.replace(temporary,directory/'_fingerprints.json')
        return True
    except (OSError,ValueError,TypeError,RecursionError):
        return False
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def light_run_bases(db: Path) -> tuple[dict,dict]:
    """One read transaction; large values never cross the SQLite/Python boundary."""
    digests = {}; paths = {}
    def add(run, label, row):
        if run in digests:
            digests[run].update(label.encode()+b'\0')
            digests[run].update(cache._json_value(row).encode());digests[run].update(b'\n')
    with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as conn:
        conn.execute('PRAGMA temp_store=MEMORY')
        conn.execute('PRAGMA query_only=ON');conn.execute('BEGIN')
        cursor = conn.execute('SELECT * FROM inspection_runs ORDER BY rowid')
        columns = [column[0] for column in cursor.description]
        run_column = columns.index('run_id')
        for row in cursor:
            run = row[run_column];digests[run] = hashlib.sha256();paths[run] = []
            add(run,'inspection_runs',row)
        used_rules = {}
        for row in conn.execute('''SELECT run_id,COUNT(*),MIN(rowid),MAX(rowid),SUM(rowid),
                json_group_array(DISTINCT rule_id) FROM rule_results GROUP BY run_id'''):
            add(row[0],'rule_results',row[1:5])
            used_rules[row[0]] = sorted(json.loads(row[5]))
        for table in LARGE_TABLES[1:]:
            for row in conn.execute(f'SELECT run_id,COUNT(*),MIN(rowid),MAX(rowid),SUM(rowid) FROM {table} GROUP BY run_id'):
                add(row[0],table,row[1:])
        for row in conn.execute('''SELECT r.run_id,c.*,s.*,v.* FROM inspection_runs r
                JOIN customers c ON c.customer_id=r.customer_id JOIN sites s ON s.site_id=r.site_id
                JOIN vcenters v ON v.vcenter_id=r.vcenter_id ORDER BY r.rowid'''):
            add(row[0],'scope',row[1:])
        for row in conn.execute('''SELECT rr.run_id,f.* FROM findings f
                JOIN rule_results rr ON rr.result_id=f.latest_result_id ORDER BY f.rowid'''):
            add(row[0],'findings',row[1:])
        # Hash each shared definition once, rather than its large JSON for every task.
        cursor = conn.execute('SELECT * FROM rules ORDER BY rowid')
        rule_column = [column[0] for column in cursor.description].index('rule_id')
        rules = {row[rule_column]:hashlib.sha256(cache._json_value(row).encode()).hexdigest() for row in cursor}
        for run in sorted(used_rules):
            for rule in used_rules[run]:
                add(run,'rules',(rule,rules.get(rule)))
        cursor = conn.execute('SELECT * FROM reports ORDER BY rowid')
        columns = [column[0] for column in cursor.description]
        for row in cursor:
            run = row[columns.index('run_id')];add(run,'reports',row)
            if (run in paths and row[columns.index('report_type')]=='json'
                    and row[columns.index('report_status')]=='success'):
                paths[run].append(row[columns.index('file_path')])
    return {run:value.hexdigest() for run,value in digests.items()}, paths


def _fingerprint(value):
    return isinstance(value,str) and len(value)==64 and all(char in '0123456789abcdef' for char in value)


def prepare_fingerprint_guard(db: Path, *, previous: dict | None = None, batch: bool = True) -> dict:
    started = perf_counter()
    stamp = database_state(db)
    rules = cache.rule_file_state()
    payload = previous or read_fingerprint_index(db)
    entries = payload.get('runs') or {}
    versions = (customer_caliber.VERSION,customer_caliber.APPROVED_PROJECTION_VERSION)
    version_matches = tuple(payload.get('version',())[:2]) == versions
    states = {}
    if payload.get('database_state')==stamp and payload.get('rule_state')==rules and version_matches:
        if all(isinstance(entry,dict) and _fingerprint(entry.get('fingerprint')) for entry in entries.values()):
            # Batch sibling paths in one directory enumeration on Windows.
            flat = [path for entry in entries.values() for path in entry['paths']]
            metadata = iter(cache.snapshot_metadata(flat))
            states = {run:tuple(next(metadata) for _ in entry['paths']) for run,entry in entries.items()}
            if all(cache.snapshot_digest(states[run])==entry['snapshots'] for run,entry in entries.items()):
                return {'db':str(db.resolve()),'database_state':stamp,'rule_state':rules,'version':tuple(payload['version']),
                        'runs':entries,'snapshot_cache':states,'used':{},'level':1,'changed_runs':[],
                        'judgment_seconds':perf_counter()-started}
    version = (tuple(payload['version']) if payload.get('rule_state')==rules and version_matches else
               cache._version_digest(*versions,rules))
    bases, paths = light_run_bases(db)
    flat = [path for run in bases for path in paths[run]]
    metadata = iter(cache.snapshot_metadata(flat))
    states = {run:tuple(next(metadata) for _ in paths[run]) for run in bases}
    runs = {};changed = []
    for run,basis in bases.items():
        old = entries.get(run) or {}
        snapshots = cache.snapshot_digest(states[run])
        valid = old.get('basis')==basis and old.get('snapshots')==snapshots and _fingerprint(old.get('fingerprint'))
        runs[run] = {'basis':basis,'paths':paths[run],'snapshots':snapshots,'version':list(version),
                     'fingerprint':old['fingerprint'] if valid else None}
        if not valid:changed.append(run)
    if batch:
        fingerprints = cache.run_fingerprints(db,{run:states[run] for run in changed})
        for run,value in fingerprints.items():runs[run]['fingerprint'] = value
    return {'db':str(db.resolve()),'database_state':stamp,'rule_state':rules,'version':version,
            'runs':runs,'snapshot_cache':states,'used':{},'level':2,'changed_runs':changed,
            'judgment_seconds':perf_counter()-started}


def validate_fingerprint_guard(guard: dict) -> bool:
    if database_state(Path(guard['db']))!=guard['database_state'] or cache.rule_file_state()!=guard['rule_state']:
        return False
    entries = guard['runs']
    flat = [path for entry in entries.values() for path in entry['paths']]
    metadata = iter(cache.snapshot_metadata(flat))
    return all(cache.snapshot_digest(tuple(next(metadata) for _ in entry['paths']))==entry['snapshots']
               for entry in entries.values())


def index_payload(guard: dict) -> dict:
    return {'format':FORMAT,'database_state':guard['database_state'],'rule_state':guard['rule_state'],
            'version':list(guard['version']),'runs':guard['runs']}
