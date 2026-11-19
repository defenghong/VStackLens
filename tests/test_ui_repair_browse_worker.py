from dataclasses import replace
from types import SimpleNamespace
import threading

from vstacklens.application.environment_groups import read_environment_groups
from vstacklens.db.connection import connect, init_db
from vstacklens.desktop.data_refresh import (
    DesktopRefreshRequest, DesktopRefreshResult, DesktopRefreshWorker, database_signature,
)
from test_history_compare import _add_run, _add_scope, _add_vcenter


def make_base(tmp_path):
    db = tmp_path / "fixture.db"
    init_db(db)
    with connect(db) as conn, conn:
        _add_scope(conn)
        owner = _add_vcenter(conn, "review.invalid")
        _add_run(conn, "historical", owner, "2026-09-01T08:00:00Z")
        _add_run(conn, "latest", owner, "2026-10-01T08:00:00Z")
    groups = read_environment_groups(db)
    group = groups[0]
    compat = tmp_path / "compat.db"
    request = DesktopRefreshRequest(
        db, tmp_path / "reports", compat, owner, None, None, None,
        database_signature(db), database_signature(compat), group_key=group.key,
    )
    return DesktopRefreshResult(
        request, None, None, [], [], ["最新风险"], [], [], None,
        asset_records=[{"object_key": "latest"}], home_view={"run_id": "latest"},
        environment_groups=groups, active_group=group, _source_proof=(),
    )


def finish_worker(worker, app):
    received, failed, changed = [], [], []
    worker.completed.connect(received.append)
    worker.failed.connect(failed.append)
    worker.source_changed.connect(changed.append)
    worker.start()
    assert worker.wait(5000)
    app.processEvents()
    return received, failed, changed


def test_historical_only_refresh_reads_one_view_and_never_replaces_latest(
    tmp_path, monkeypatch, qt_application_lifetime,
):
    from vstacklens.application import historical_view

    base = make_base(tmp_path)
    reads = []
    historical = object()

    def read(service, db, run_id, *, environment_group, environment_id, products, cancelled):
        reads.append((run_id, environment_group.key, environment_id, threading.get_ident()))
        return historical

    monkeypatch.setattr(historical_view, "read_historical_view", read)
    selected = replace(base.request, browse_run_id="historical")
    assert selected.environment_scope == base.request.scope and selected.scope != base.request.scope
    worker = DesktopRefreshWorker(SimpleNamespace(), selected, base_result=base)
    results, errors, changed = finish_worker(worker, qt_application_lifetime)
    assert not errors and not changed and len(results) == 1
    current = results[0]
    assert current.home_view is base.home_view and current.risk_items is base.risk_items
    assert current.asset_records is base.asset_records and current.historical_view is historical
    assert not current.browse_rejected
    assert reads[0][:3] == ("historical", base.active_group.key, base.active_group.representative_id)
    assert reads[0][3] != threading.get_ident()

    denied = replace(selected, browse_run_id="foreign-task")
    worker = DesktopRefreshWorker(SimpleNamespace(), denied, base_result=current)
    rejected, errors, changed = finish_worker(worker, qt_application_lifetime)
    assert not errors and not changed and rejected[0].browse_rejected
    assert rejected[0].historical_view is None and rejected[0].home_view is base.home_view

    worker = DesktopRefreshWorker(SimpleNamespace(), base.request, base_result=rejected[0])
    restored, errors, changed = finish_worker(worker, qt_application_lifetime)
    assert not errors and not changed and restored[0].historical_view is None
    assert not restored[0].browse_rejected and restored[0].home_view is base.home_view
    assert len(reads) == 1


def test_changed_database_during_historical_read_is_discarded(tmp_path, monkeypatch, qt_application_lifetime):
    from vstacklens.application import historical_view

    base = make_base(tmp_path)
    selected = replace(base.request, browse_run_id="historical")

    def change_source(service, db, run_id, **kwargs):
        with connect(db) as conn, conn:
            conn.execute("UPDATE inspection_runs SET error_message='fixture change' WHERE run_id=?", (run_id,))
        return object()

    monkeypatch.setattr(historical_view, "read_historical_view", change_source)
    worker = DesktopRefreshWorker(SimpleNamespace(), selected, base_result=base)
    results, errors, changed = finish_worker(worker, qt_application_lifetime)
    assert not results and not errors and changed == [selected]
    assert base.home_view == {"run_id": "latest"}
