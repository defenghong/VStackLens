import sqlite3
import threading
import time

from vstacklens.db.connection import init_db
from vstacklens.desktop.plan_runtime import PlanRuntimeWorker, PlanRuntimeState
from test_desktop_async_refresh import desktop, dashboard, pump  # noqa: F401
from test_stage3_batch_inspection import setup  # noqa: F401


def test_empty_database_checks_reuse_one_thread_and_never_read_sql_on_gui(desktop,monkeypatch):
    create,release,app = desktop
    release.set()
    window = create(lambda *_args,**_kwargs:dashboard('global'))
    pump(app,lambda:window._data_refresh_worker is None and window._data_refresh_last is not None)
    window._plan_timer.stop()
    init_db(window._db_path())
    calls = []
    original = sqlite3.connect
    monkeypatch.setattr(sqlite3,'connect',lambda *a,**k:(calls.append(threading.get_ident()),original(*a,**k))[1])
    window._plan_timer_tick()
    worker = window.plan_tick_worker
    assert isinstance(worker,PlanRuntimeWorker)
    pump(app,lambda:bool(calls))
    for _ in range(20):
        window._plan_timer_tick()
        window._reload_plans()
        app.processEvents()
        assert window.plan_tick_worker is worker
    assert calls and all(t!=threading.get_ident() for t in calls)
    assert len(window.findChildren(PlanRuntimeWorker)) == 1


def test_enabled_future_plan_checks_and_snapshot_are_background_only(setup,qt_application_lifetime,monkeypatch):
    from vstacklens.application.scheduled_inspection import ScheduledInspectionService
    _single,batch,settings,ids,_credentials,control = setup
    manager = ScheduledInspectionService(settings.db_path,batch_manager=batch)
    plan = manager.save_plan(name='隔离未到期计划',environment_ids=ids,settings=settings)
    state = PlanRuntimeState(settings.db_path,manager=manager)
    worker = PlanRuntimeWorker(state,interval=.05)
    snapshots,errors,calls = [],[],[]
    worker.snapshot_ready.connect(lambda *args:snapshots.append(args))
    worker.failed.connect(errors.append)
    original = sqlite3.connect
    monkeypatch.setattr(sqlite3,'connect',lambda *a,**k:(calls.append(threading.get_ident()),original(*a,**k))[1])
    try:
        worker.request_snapshot();worker.start()
        pump(qt_application_lifetime,lambda:bool(snapshots))
        assert snapshots[-1][1][0]['schedule_id'] == plan['schedule_id']
        assert not control['calls'] and not errors
        assert calls and all(t!=threading.get_ident() for t in calls)
    finally:
        worker.request_cancel();assert worker.wait(5000)
        manager.finish_shutdown()
        worker.deleteLater()


def test_unchanged_database_refresh_keeps_complete_view_without_repainting(desktop,monkeypatch):
    create,release,app=desktop;release.set()
    window=create(lambda *_a,**_k:dashboard('global'))
    pump(app,lambda:window._data_refresh_worker is None and window._data_refresh_last is not None)
    calls=[];original=window._populate_dashboard
    monkeypatch.setattr(window,'_populate_dashboard',lambda value:(calls.append(value),original(value))[1])
    window._refresh_all_data()
    pump(app,lambda:window._data_refresh_worker is None and not window._data_refresh_scheduled)
    assert not calls
    window._data_refresh_service.get_latest_valid_desktop_data=lambda *_a,**_k:dashboard('changed')
    window._refresh_all_data()
    pump(app,lambda:window._data_refresh_worker is None and not window._data_refresh_scheduled)
    assert calls and window._overview.run_id=='changed'
