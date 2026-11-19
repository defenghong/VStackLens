"""Run-scoped cache hits must not hide changes in saved evidence."""
import json
import os

from vstacklens.application import InspectionService
from vstacklens.db.connection import connect
from vstacklens.reports import customer_caliber
from test_history_compare import UUID_A, _add_asset, _add_rule_result, _add_run, _add_vcenter_object, _prepare_db


def test_streamed_projection_fingerprint_matches_original_bytes():
    from vstacklens.reports.customer_caliber import _projection_digest
    data = {'unicode': '风险与证据', 'mixed': [None, True, 3, 1.25, {'z': 'a' * 100000, 'a': '字'}]}
    assert _projection_digest(data, yield_for_ui=True) == _projection_digest(data)


def test_unrelated_database_write_reuses_run_but_evidence_change_does_not(tmp_path, monkeypatch):
    db = _prepare_db(tmp_path)
    vc = 'vc-vc-a.example'
    with connect(db) as conn:
        for i in (1, 2):
            run_id = f'run-a{i}'
            _add_run(conn, run_id, vc, f'2026-09-0{i}T10:00:00+00:00')
            _add_vcenter_object(conn, run_id, vc, UUID_A)
            _add_asset(conn, run_id, vc, 'VirtualMachine', 'vm-1', 'app-01')
            _add_rule_result(conn, run_id, vc, 'VSL-VM-001', 'VirtualMachine', 'vm-1', 'app-01')
        conn.commit()
    import vstacklens.application.caliber_reader as reader
    original = reader.load_run
    calls = []

    def counted(path, run_id):
        calls.append(run_id)
        return original(path, run_id)

    monkeypatch.setattr(reader, 'load_run', counted)
    svc = InspectionService(config_path=tmp_path / 'config.json')
    before = svc.get_customer_caliber(db, 'run-a1')
    svc.get_customer_caliber(db, 'run-a2')
    with connect(db) as conn:
        conn.execute("UPDATE inspection_runs SET progress_percent=12 WHERE run_id='run-a2'")
        conn.commit()
    assert svc.get_customer_caliber(db, 'run-a1') == before
    assert calls == ['run-a1', 'run-a2']
    with connect(db) as conn:
        conn.execute("UPDATE rule_results SET evidence_json=? WHERE run_id='run-a1'",
                     (json.dumps({'diagnostic_test': 'changed'}),))
        conn.commit()
    changed = svc.get_customer_caliber(db, 'run-a1')
    assert calls == ['run-a1', 'run-a2', 'run-a1']
    assert changed == original(db, 'run-a1')
    monkeypatch.setattr(customer_caliber, 'VERSION', customer_caliber.VERSION + '-test')
    svc.get_customer_caliber(db, 'run-a1')
    assert calls[-1] == 'run-a1' and len(calls) == 4


def test_snapshot_appearing_invalidates_cached_fallback(tmp_path, monkeypatch):
    db = _prepare_db(tmp_path)
    vc = 'vc-vc-a.example'
    snapshot = tmp_path / 'was-missing.json'
    with connect(db) as conn:
        _add_run(conn, 'run-a1', vc, '2026-09-01T10:00:00+00:00')
        _add_vcenter_object(conn, 'run-a1', vc, UUID_A)
        _add_rule_result(conn, 'run-a1', vc, 'VSL-VM-001', 'VirtualMachine', 'vm-1', 'app-01')
        conn.execute('''INSERT INTO reports (report_id,run_id,customer_id,site_id,vcenter_id,
            report_name,report_type,report_status,file_path,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)''', ('rep-1', 'run-a1', 'cust-env', 'site-env', vc,
            'missing', 'json', 'success', str(snapshot), '2026', '2026'))
        conn.commit()
    import vstacklens.application.caliber_reader as reader
    original = reader.load_run
    calls = []
    monkeypatch.setattr(reader, 'load_run', lambda *args: (calls.append(args[1]), original(*args))[1])
    svc = InspectionService(config_path=tmp_path / 'config.json')
    first = svc.get_customer_caliber(db, 'run-a1')
    assert svc.get_customer_caliber(db, 'run-a1') == first and len(calls) == 1
    snapshot.write_text('{}', encoding='utf-8')  # invalid snapshot safely falls back
    assert svc.get_customer_caliber(db, 'run-a1') == first and len(calls) == 2
    metadata = snapshot.stat()
    snapshot.write_text('[ ]', encoding='utf-8')  # normal metadata change; no restored timestamp
    assert svc.get_customer_caliber(db, 'run-a1') == first and len(calls) == 3
