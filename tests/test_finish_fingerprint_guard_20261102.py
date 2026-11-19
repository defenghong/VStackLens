"""No schema change: normal append/delete writes have run-scoped source proofs."""
from contextlib import closing
import json
import os

import pytest

from vstacklens.application import InspectionService, caliber_cache, caliber_reader
from vstacklens.db.connection import connect
from vstacklens.db.repositories import insert_report
from test_history_compare import UUID_A, _add_run, _add_vcenter_object, _add_rule_result, _prepare_db


@pytest.fixture
def two_runs(tmp_path, monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path/'local'))
    monkeypatch.setenv('APPDATA', str(tmp_path/'roaming'))
    db = _prepare_db(tmp_path)
    with closing(connect(db)) as conn, conn:
        for index in (1, 2):
            run = f'run-a{index}'
            _add_run(conn, run, 'vc-vc-a.example', f'2026-09-0{index}T10:00:00+00:00')
            _add_vcenter_object(conn, run, 'vc-vc-a.example', UUID_A)
            _add_rule_result(conn, run, 'vc-vc-a.example', 'VSL-CL-001',
                             'ClusterComputeResource', 'cluster', 'cluster')
    return db


def guarded_read(service, db, runs):
    assert service.begin_fingerprint_guard(db)
    values = [service.get_customer_caliber_summary(db, run) for run in runs]
    assert service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()
    return values


def test_light_guard_recomputes_only_the_append_delete_affected_run(two_runs, tmp_path, monkeypatch):
    db = two_runs
    counts, loads = [], []
    original_fp, original_load = caliber_cache.run_fingerprint, caliber_reader.load_run
    monkeypatch.setattr(caliber_cache, 'run_fingerprint', lambda *a: (counts.append(a[1]), original_fp(*a))[1])
    monkeypatch.setattr(caliber_reader, 'load_run', lambda *a: (loads.append(a[1]), original_load(*a))[1])
    original = guarded_read(InspectionService(config_path=tmp_path/'one.json'), db, ['run-a1', 'run-a2'])
    assert counts == ['run-a1', 'run-a2'] and loads == ['run-a1', 'run-a2']
    counts.clear(); loads.clear()
    assert guarded_read(InspectionService(config_path=tmp_path/'two.json'), db, ['run-a1', 'run-a2']) == original
    assert counts == [] and loads == []

    with closing(connect(db)) as conn, conn:
        row = dict(conn.execute("SELECT * FROM rule_results WHERE run_id='run-a1'").fetchone())
        evidence = json.loads(row['evidence_json'])
        evidence['current_value'] = '离线更改后的值'
        row['evidence_json'] = json.dumps(evidence)
        conn.execute("DELETE FROM rule_results WHERE run_id='run-a1'")
        conn.execute(f"INSERT INTO rule_results ({','.join(row)}) VALUES ({','.join('?' for _ in row)})",tuple(row.values()))
    updated = guarded_read(InspectionService(config_path=tmp_path/'three.json'), db, ['run-a1', 'run-a2'])
    assert counts == ['run-a1']
    assert loads == ['run-a1']  # Unrelated run still hits its existing full cache.
    assert updated[1] == original[1]


def test_bad_index_falls_back_and_rebuilds(two_runs, tmp_path, monkeypatch):
    db = two_runs
    expected = guarded_read(InspectionService(config_path=tmp_path/'first.json'), db, ['run-a1'])
    index = caliber_cache._cache_directory(db)/'_fingerprints.json'
    index.write_text('{broken', encoding='utf-8')
    calls = []
    original = caliber_cache.run_fingerprint
    monkeypatch.setattr(caliber_cache, 'run_fingerprint', lambda *a: (calls.append(a[1]), original(*a))[1])
    assert guarded_read(InspectionService(config_path=tmp_path/'second.json'), db, ['run-a1']) == expected
    assert calls == ['run-a1'] and json.loads(index.read_text(encoding='utf-8'))['payload']['format'] == 2


def test_normal_snapshot_rewrite_invalidates_index(two_runs, tmp_path, monkeypatch):
    db = two_runs
    snapshot = tmp_path/'snapshot.json'
    snapshot.write_text('{"sample":1}', encoding='utf-8')  # Invalid report is intentionally reconstructed from DB.
    with closing(connect(db)) as conn, conn:
        run = conn.execute("SELECT customer_id,site_id,vcenter_id FROM inspection_runs WHERE run_id='run-a1'").fetchone()
        insert_report(conn, 'run-a1', run['customer_id'], run['site_id'], run['vcenter_id'],
                      str(snapshot), report_type='json')
    expected = guarded_read(InspectionService(config_path=tmp_path/'first.json'), db, ['run-a1'])
    info = snapshot.stat()
    snapshot.write_text('{"sample":2}', encoding='utf-8')
    calls = []
    original = caliber_cache.run_fingerprint
    monkeypatch.setattr(caliber_cache, 'run_fingerprint', lambda *a: (calls.append(a[1]), original(*a))[1])
    assert guarded_read(InspectionService(config_path=tmp_path/'second.json'), db, ['run-a1']) == expected
    assert calls == ['run-a1']


def test_database_change_during_guard_is_not_published(two_runs, tmp_path):
    db = two_runs
    service = InspectionService(config_path=tmp_path/'cfg.json')
    assert service.begin_fingerprint_guard(db)
    service.get_customer_caliber_summary(db, 'run-a1')
    with closing(connect(db)) as conn, conn:
        conn.execute("UPDATE rule_results SET evidence_json='{}' WHERE run_id='run-a1'")
    assert not service.validate_fingerprint_guard(publish=True)
    service.end_fingerprint_guard()


def test_summary_is_independent_of_full_payload_and_detects_its_own_corruption(two_runs, tmp_path, monkeypatch):
    db = two_runs
    guarded_read(InspectionService(config_path=tmp_path/'seed.json'), db, ['run-a1'])
    version = caliber_cache.caliber_version()
    fingerprint = caliber_cache.run_fingerprint(db, 'run-a1', caliber_cache.snapshot_state(db, 'run-a1'))
    path = caliber_cache._cache_file(db, 'run-a1', version, fingerprint)
    expected = caliber_cache.read_disk_cache_summary(db, 'run-a1', version, fingerprint)
    path.write_bytes(b'{invalid-full-payload')
    assert caliber_cache.read_disk_cache_summary(db, 'run-a1', version, fingerprint) == expected
    assert caliber_cache.read_disk_cache(db, 'run-a1', version, fingerprint) is None
    path.with_suffix('.summary').write_text('{invalid-summary', encoding='utf-8')
    assert caliber_cache.read_disk_cache_summary(db, 'run-a1', version, fingerprint) is None


def test_sixty_summaries_survive_full_payload_eviction(tmp_path, monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'local'))
    monkeypatch.setattr(caliber_cache,'_CACHE_LIMIT_BYTES',64*1024)
    db = tmp_path/'sixty.db'
    version = ('v','p','r')
    for i in range(60):
        value = {'run_id':str(i),'state':'legacy','counts':{'P1':i,'P2':0,'P3':0,'P4':0},
                 'health':{'label':'旧口径','assessment_limited':True},'evidence':'x'*8192}
        assert caliber_cache.write_disk_cache(db,str(i),version,str(i),value)
    directory = caliber_cache._cache_directory(db)
    caliber_cache.enforce_disk_cache_limit(limit_bytes=64*1024)
    assert len(list(directory.glob('*.json'))) < 60
    assert len(list(directory.glob('*.summary'))) == 60
    for i in range(60):
        summary = caliber_cache.read_disk_cache_summary(db,str(i),version,str(i))
        assert summary['counts']['P1'] == i
    caliber_cache.prune_disk_cache(db,{str(i) for i in range(1,60)},limit_bytes=1)
    assert len(list(directory.glob('*.summary'))) == 59
    assert not list(directory.glob('*.json'))


def test_history_options_use_summary_and_keep_full_reads_to_compared_runs(two_runs,tmp_path,monkeypatch):
    db = two_runs
    service = InspectionService(config_path=tmp_path/'cfg.json')
    expected = service.get_history_comparison(db)
    original = service.get_customer_caliber
    full_reads = []
    monkeypatch.setattr(service,'get_customer_caliber',lambda path,run: (full_reads.append(run),original(path,run))[1])
    assert service.get_history_comparison(db) == expected
    assert set(full_reads) <= {expected.baseline_run_id, expected.comparison_run_id}


def test_captured_payload_freezes_values_without_losing_large_integers(tmp_path,monkeypatch):
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'local'))
    db=tmp_path/'data.db';version=('v','p','r')
    value={'nested':[{'value':2**90,'text':'证据'}]}
    captured=caliber_cache.capture_caliber_payload(value)
    value['nested'][0]['text']='changed later'
    assert caliber_cache.write_serialized_disk_cache(db,'run',version,'fp',captured)
    assert caliber_cache.read_disk_cache(db,'run',version,'fp')=={'nested':[{'value':2**90,'text':'证据'}]}


def test_latest_and_trend_queries_keep_the_saved_run_scope(two_runs,tmp_path):
    service=InspectionService(config_path=tmp_path/'cfg.json')
    with closing(connect(two_runs)) as conn:
        assert isinstance(service._risk_trend(conn,run_id='run-a2'),list)
    data=service.get_latest_valid_desktop_data(two_runs)
    assert data.has_data and data.run_id=='run-a2'
