"""The disposable replay slice must preserve all recorded evidence and isolation."""
from __future__ import annotations

import hashlib
import sqlite3

from vstacklens.application import caliber_reader
from vstacklens.db.connection import connect
from test_history_compare import UUID_A, UUID_B, _add_run, _add_rule_result, _add_vcenter_object, _prepare_db


def seed_two_environments(tmp_path):
    db = _prepare_db(tmp_path)
    with connect(db) as conn:
        for run_id, vc, uuid, rule, asset in (
            ('run-a', 'vc-vc-a.example', UUID_A, 'VSL-VM-001', 'only-a'),
            ('run-b', 'vc-vc-b.example', UUID_B, 'VSL-VM-007', 'only-b'),
        ):
            _add_run(conn, run_id, vc, '2026-09-01T10:00:00+00:00')
            _add_vcenter_object(conn, run_id, vc, uuid)
            _add_rule_result(conn, run_id, vc, rule, 'VirtualMachine', asset, asset)
        conn.commit()
    return db


def direct(db, run_id):
    with sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA query_only=ON')
        return caliber_reader.load_connection(conn, run_id)


def test_memory_slice_matches_full_read_only_replay_without_mixing_runs(tmp_path):
    db = seed_two_environments(tmp_path)
    before = hashlib.sha256(db.read_bytes()).digest()
    for run_id in ('run-a', 'run-b'):
        assert caliber_reader.load_run(db, run_id) == direct(db, run_id)
    assert hashlib.sha256(db.read_bytes()).digest() == before


def test_memory_slice_failure_falls_back_to_original_read_only_path(tmp_path, monkeypatch):
    db = seed_two_environments(tmp_path)
    expected = direct(db, 'run-a')
    def unavailable(*_args):
        raise sqlite3.OperationalError('synthetic temporary memory unavailable')
    monkeypatch.setattr(caliber_reader, '_load_run_from_memory_slice', unavailable)
    assert caliber_reader.load_run(db, 'run-a') == expected


def test_existing_snapshot_uses_existing_path_even_if_it_is_invalid(tmp_path, monkeypatch):
    from vstacklens.db.repositories import insert_report
    db = seed_two_environments(tmp_path)
    snapshot = tmp_path / 'corrupt-snapshot.json'
    snapshot.write_text('{incomplete', encoding='utf-8')
    with connect(db) as conn:
        insert_report(conn, 'run-a', 'cust-env', 'site-env', 'vc-vc-a.example',
                      str(snapshot), report_type='json')
        conn.commit()
    expected = direct(db, 'run-a')
    def forbidden(*_args):
        raise AssertionError('Existing snapshots should use the original path')
    monkeypatch.setattr(caliber_reader, '_load_run_from_memory_slice', forbidden)
    assert caliber_reader.load_run(db, 'run-a') == expected
