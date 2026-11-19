"""Persistent cache must preserve source validity and never save credentials."""
import json
import os
from pathlib import Path

import pytest

from vstacklens.application import InspectionService
from vstacklens.application import caliber_cache
from vstacklens.db.connection import connect
from test_history_compare import UUID_A, _add_run, _add_vcenter_object, _add_rule_result, _prepare_db


@pytest.fixture(autouse=True)
def isolated_local_data(tmp_path, monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path / 'local'))


def test_disk_cache_matches_reconstruction_then_rebuilds_corrupt_and_changed_data(tmp_path, monkeypatch):
    db = _prepare_db(tmp_path)
    with connect(db) as conn:
        _add_run(conn, 'run-a1', 'vc-vc-a.example', '2026-09-01T10:00:00+00:00')
        _add_vcenter_object(conn, 'run-a1', 'vc-vc-a.example', UUID_A)
        _add_rule_result(conn, 'run-a1', 'vc-vc-a.example', 'VSL-CL-001', 'ClusterComputeResource', 'cluster', 'cluster')
    from vstacklens.application import caliber_reader
    original = caliber_reader.load_run
    calls = []
    monkeypatch.setattr(caliber_reader, 'load_run', lambda *args: (calls.append(args[1]), original(*args))[1])
    cold = InspectionService(config_path=tmp_path/'cfg1.json').get_customer_caliber(db, 'run-a1')
    files = list(caliber_cache._cache_directory(db).glob('*.json'))
    assert len(files) == 1 and calls == ['run-a1']
    warm = InspectionService(config_path=tmp_path/'cfg2.json').get_customer_caliber(db, 'run-a1')
    assert warm == cold and calls == ['run-a1']
    from vstacklens.reports.customer_caliber import public_summary
    summary = InspectionService(config_path=tmp_path/'cfg-summary.json').get_customer_caliber_summary(db, 'run-a1')
    assert summary == public_summary(cold) and calls == ['run-a1']
    files[0].write_text('{corrupted', encoding='utf-8')
    recovered = InspectionService(config_path=tmp_path/'cfg3.json').get_customer_caliber(db, 'run-a1')
    assert recovered == cold and calls == ['run-a1', 'run-a1']
    data = json.loads(files[0].read_text(encoding='utf-8'))
    data['__caliber_payload__']['state'] = 'tampered-without-changing-the-checksum'
    files[0].write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    assert InspectionService(config_path=tmp_path/'cfg4.json').get_customer_caliber(db, 'run-a1') == cold
    assert calls == ['run-a1', 'run-a1', 'run-a1']
    with connect(db) as conn:
        conn.execute("UPDATE rule_results SET evidence_json=? WHERE run_id='run-a1'", (json.dumps({'changed': True}),))
    InspectionService(config_path=tmp_path/'cfg5.json').get_customer_caliber(db, 'run-a1')
    assert calls == ['run-a1'] * 4


@pytest.mark.parametrize('value', [
    {'password': 'fixture-private'}, {'license_key': 'fixture-private'}, {'evidence': 'token=fixture-private'},
    {'evidence': '<password>fixture-private</password>'},
    {'evidence': 'https://user:fixture-private@example.invalid'},
    {'evidence': '-----BEGIN PRIVATE KEY-----'},
])
def test_secret_material_is_never_written_to_cache(tmp_path, value):
    db = tmp_path/'test.db'
    assert not caliber_cache.write_disk_cache(db, 'run', ('v', 'p', 'r'), 'fingerprint', value)
    assert not list((tmp_path/'local').rglob('*.json'))


def test_pruning_is_scoped_to_database_and_evicts_least_recently_used(tmp_path):
    db_a, db_b = tmp_path/'a.db', tmp_path/'b.db'
    version = ('v', 'p', 'r')
    assert caliber_cache.write_disk_cache(db_a, 'live', version, 'a', {'result': 'old'})
    assert caliber_cache.write_disk_cache(db_a, 'removed', version, 'b', {'result': 'removed'})
    assert caliber_cache.write_disk_cache(db_b, 'other-db', version, 'c', {'result': 'other'})
    live = caliber_cache._cache_file(db_a, 'live', version, 'a')
    other = caliber_cache._cache_file(db_b, 'other-db', version, 'c')
    os.utime(live, (10, 10)); os.utime(other, (20, 20))
    caliber_cache.prune_disk_cache(db_a, {'live'})
    assert live.exists() and other.exists()
    assert not caliber_cache._cache_file(db_a, 'removed', version, 'b').exists()
    caliber_cache.prune_disk_cache(db_a, {'live'}, limit_bytes=other.stat().st_size)
    assert not live.exists() and other.exists()
