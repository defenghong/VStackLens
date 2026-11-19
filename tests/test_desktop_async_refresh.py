"""Real Qt refresh lifecycle and historical-result preservation tests."""
from __future__ import annotations

from concurrent.futures import CancelledError
from dataclasses import asdict
import json
from pathlib import Path
import threading
import time

import pytest
from PySide6.QtCore import QTimer
from shiboken6 import isValid

from vstacklens.application import DashboardData, DesktopInspectionConfig, InspectionService, ReportCenterItem
from vstacklens.db.connection import connect, init_db
from vstacklens.desktop.app import MainWindow
from vstacklens.reports.history_compare import HistoryComparisonBuilder

from test_history_compare import (
    UUID_A, _add_asset, _add_rule_result, _add_run, _add_vcenter_object, _prepare_db,
)


ROOT = Path(__file__).resolve().parents[1]


def pump(app, predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.002)
    assert predicate(), "Desktop refresh did not settle"


def dashboard(name):
    return DashboardData(
        has_data=True, run_id=name, customer_name=name, site_name="offline", vcenter="fixture",
        score=None, health_status="评估受限", risk_summary={"P1": 0, "P2": 0, "P3": 0},
        health_impact={}, asset_summary={}, risk_trend=[], top_risks=[], recent_reports=[],
        customer_caliber={"state": "legacy", "counts": {}, "categories": [],
                          "health": {"label": "评估受限", "assessment_limited": True}},
    )


@pytest.fixture
def desktop(tmp_path, monkeypatch, qt_application_lifetime):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setattr(MainWindow, "_refresh_upgrade_hcl_status", lambda self: None)
    service = InspectionService(config_path=tmp_path / "config.json")
    service.save_config(DesktopInspectionConfig(
        db_path=tmp_path / "isolated.db", report_output_dir=tmp_path / "reports",
        rulepack_path=ROOT / "rulepacks" / "builtin-vsphere-v1",
    ))
    comparison = service._history_comparison_from_dict({"state": "empty", "run_options": [], "summary_text": "无历史"})
    service.list_report_history = lambda *args, **kwargs: []
    service.list_report_packages = lambda *args, **kwargs: []
    service.list_platform_findings = lambda *args, **kwargs: []
    service.list_platform_assets = lambda *args, **kwargs: []
    service.list_certificate_license_evidence = lambda *args, **kwargs: []
    service.get_history_comparison = lambda *args, **kwargs: comparison
    release = threading.Event()
    created = []

    def create(read):
        service.get_latest_valid_desktop_data = read
        window = MainWindow(service=service)
        window._plan_timer.stop()
        window.show()
        created.append(window)
        return window

    yield create, release, qt_application_lifetime
    release.set()
    for window in created:
        if not isValid(window):
            continue
        if not window._batch_closing:
            window._begin_exit()
        pump(qt_application_lifetime, lambda: window._exit_ready, timeout=8)


def test_window_stays_responsive_and_duplicate_requests_coalesce(desktop):
    create, release, app = desktop
    started = threading.Event()
    calls = []
    main_thread = threading.get_ident()

    def read(_db, *, environment_id=None, cancel_requested=None):
        calls.append(threading.get_ident())
        started.set()
        while not release.wait(0.01):
            if cancel_requested and cancel_requested():
                raise CancelledError()
        return dashboard(environment_id or "global")

    window = create(read)
    pump(app, started.is_set)
    ticked = []
    QTimer.singleShot(0, lambda: ticked.append(True))
    begin = time.monotonic()
    window.go_to_module("risk_center")
    window._refresh_all_data()
    window._refresh_all_data()
    pump(app, lambda: bool(ticked), timeout=2)
    assert time.monotonic() - begin < 2
    assert len(calls) == 1 and calls[0] != main_thread
    assert window.dashboard_stack.currentIndex() == 2
    assert not window.product_connection_tabs.widget(1).isEnabled()
    assert not window.product_connection_tabs.widget(2).isEnabled()
    release.set()
    pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None)
    assert window._overview.run_id == "global"
    assert window.product_connection_tabs.widget(1).isEnabled()
    assert window.product_connection_tabs.widget(2).isEnabled()


def test_switching_environment_discards_cancelled_result(desktop, monkeypatch):
    create, release, app = desktop
    waiting_a = threading.Event()
    cancelled_a = threading.Event()
    applied = []

    def read(_db, *, environment_id=None, cancel_requested=None):
        if environment_id == "A":
            waiting_a.set()
            while not release.wait(0.01):
                if cancel_requested and cancel_requested():
                    cancelled_a.set()
                    raise CancelledError()
        return dashboard(environment_id or "global")

    window = create(read)
    original = window._refresh_all_data_impl
    def record(result):
        applied.append(result.request.environment_id)
        original(result)
    monkeypatch.setattr(window, "_refresh_all_data_impl", record)
    pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None)
    window._environment_id = "A"
    window._refresh_all_data()
    pump(app, waiting_a.is_set)
    window._environment_id = "B"
    window._refresh_all_data()
    assert window._scope_overview is None
    pump(app, lambda: window._data_refresh_worker is None and window._scope_overview is not None
         and window._scope_overview.run_id == "B")
    assert cancelled_a.is_set()
    assert "A" not in applied and applied[-1] == "B"


def test_exit_waits_for_refresh_to_cancel_and_finish(desktop):
    create, release, app = desktop
    started = threading.Event()
    stopped = threading.Event()

    def read(_db, *, environment_id=None, cancel_requested=None):
        started.set()
        while not release.wait(0.01):
            if cancel_requested and cancel_requested():
                stopped.set()
                raise CancelledError()
        return dashboard("global")

    window = create(read)
    pump(app, started.is_set)
    worker = window._data_refresh_worker
    window._begin_exit()
    pump(app, lambda: window._exit_ready)
    assert stopped.is_set()
    assert window._data_refresh_worker is None
    assert not isValid(worker) or not worker.isRunning()


def test_finished_worker_with_queued_callback_cannot_replace_new_scope(desktop, monkeypatch):
    create, release, app = desktop
    started = threading.Event()
    applied = []

    def read(_db, *, environment_id=None, cancel_requested=None):
        if environment_id is None and not started.is_set():
            started.set()
            assert release.wait(5)
        return dashboard(environment_id or "global")

    window = create(read)
    original = window._refresh_all_data_impl
    def record(result):
        applied.append(result.request.environment_id)
        original(result)
    monkeypatch.setattr(window, "_refresh_all_data_impl", record)
    pump(app, started.is_set)
    old = window._data_refresh_worker
    release.set()
    assert old.wait(5000)  # Native completion precedes queued GUI callbacks.
    assert window._data_refresh_worker is old
    window._environment_id = "B"
    window._refresh_all_data()
    pump(app, lambda: window._data_refresh_worker is None and window._scope_overview is not None
         and window._scope_overview.run_id == "B")
    assert applied == ["B"]


def test_database_change_during_read_discards_old_snapshot(desktop, tmp_path, monkeypatch):
    create, release, app = desktop
    init_db(tmp_path / "isolated.db")
    started = threading.Event()
    calls = []
    applied = []

    def read(_db, *, environment_id=None, cancel_requested=None):
        calls.append(len(calls) + 1)
        run = calls[-1]
        if run == 1:
            started.set()
            assert release.wait(5)
        return dashboard(f"snapshot-{run}")

    window = create(read)
    original = window._refresh_all_data_impl
    def record(result):
        applied.append(result.dashboard.run_id)
        original(result)
    monkeypatch.setattr(window, "_refresh_all_data_impl", record)
    pump(app, started.is_set)
    with connect(tmp_path / "isolated.db") as conn:
        conn.execute("CREATE TABLE async_refresh_change (id INTEGER)")
        conn.commit()
    release.set()
    pump(app, lambda: window._data_refresh_worker is None and window._overview is not None)
    assert len(calls) >= 2
    assert "snapshot-1" not in applied
    assert window._overview.run_id == f"snapshot-{calls[-1]}"


def test_failed_load_remains_unknown_and_page_switch_can_retry(desktop):
    create, _release, app = desktop
    calls = []
    def read(_db, *, environment_id=None, cancel_requested=None):
        calls.append(True)
        if len(calls) == 1:
            raise OSError("synthetic read error")
        return dashboard("recovered")

    window = create(read)
    pump(app, lambda: len(calls) == 1 and window._data_refresh_worker is None)
    assert window._overview is None
    assert "加载失败" in window._dashboard_loading_label.text()
    assert window.dashboard_stack.currentIndex() == 2
    window.go_to_module("risk_center")
    pump(app, lambda: window._data_refresh_worker is None and window._overview is not None)
    assert len(calls) == 2 and window._overview.run_id == "recovered"


def test_unreadable_database_is_not_displayed_as_an_empty_healthy_result(desktop, tmp_path):
    create, _release, app = desktop
    (tmp_path / "isolated.db").write_bytes(b"not a sqlite database")
    window = create(lambda *_args, **_kwargs: dashboard("must-not-appear"))
    pump(app, lambda: window._data_refresh_worker is None and "加载失败" in window._dashboard_loading_label.text())
    assert window._overview is None
    assert window.dashboard_stack.currentIndex() == 2


def test_registered_inspection_waits_for_pending_archive_refresh(desktop):
    create, release, app = desktop
    started = threading.Event()
    def read(_db, *, environment_id=None, cancel_requested=None):
        started.set()
        while not release.wait(0.01):
            if cancel_requested and cancel_requested():
                raise CancelledError()
        return dashboard(environment_id or "global")

    window = create(read)
    pump(app, started.is_set)
    window._inspection_environment_id = "registered-target"
    window._start_inspection()
    assert window.worker is None
    assert "环境资料正在更新" in window.status_label.text()
    release.set()


def test_entering_report_center_detects_external_report_without_db_change(desktop, tmp_path):
    create, _release, app = desktop
    window = create(lambda _db, *, environment_id=None, cancel_requested=None: dashboard("global"))
    pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None)
    report_dir = tmp_path / "new-report"
    report_dir.mkdir()
    html = report_dir / "index.html"
    html.write_text("offline test", encoding="utf-8")
    item = ReportCenterItem(
        run_id=None, report_path=html, report_dir=report_dir, payload_path=None,
        title="外部新增报告", customer_name="离线客户", site_name="离线环境",
        assessment_time="2026-10-01T00:00:00Z", score=None, risk_summary={}, asset_summary={},
        top_risks=[], history_summary="", status="success", report_type="html_package", path_hint=str(html),
    )
    window._data_refresh_service.list_report_packages = lambda *args, **kwargs: [item]
    window.go_to_module("report_center")
    pump(app, lambda: any(row.title == item.title for row in window._report_items), timeout=3)


def test_report_only_rescan_does_not_block_unchanged_archive(desktop):
    create, release, app = desktop
    window = create(lambda _db, *, environment_id=None, cancel_requested=None: dashboard("global"))
    pump(app, lambda: window._data_refresh_worker is None and window._data_refresh_last is not None)
    started = threading.Event()
    def slow_reports(*_args, **_kwargs):
        started.set()
        assert release.wait(5)
        return []
    window._data_refresh_service.list_report_packages = slow_reports
    window.go_to_module("report_center")
    pump(app, started.is_set)
    assert not window._archive_refresh_pending
    assert window.environment_table.isEnabled()
    release.set()
    pump(app, lambda: window._data_refresh_worker is None)


def test_missing_snapshot_history_reuse_preserves_full_comparison(tmp_path, monkeypatch):
    db = _prepare_db(tmp_path)
    vcenter = "vc-vc-a.example"
    with connect(db) as conn:
        for index in (1, 2):
            run_id = f"run-a{index}"
            _add_run(conn, run_id, vcenter, f"2026-09-0{index}T10:00:00+00:00")
            _add_vcenter_object(conn, run_id, vcenter, UUID_A)
            _add_asset(conn, run_id, vcenter, "VirtualMachine", "vm-1", "app-01")
            _add_rule_result(conn, run_id, vcenter, "VSL-VM-001", "VirtualMachine", "vm-1", "app-01")
            conn.execute("""INSERT INTO reports (report_id,run_id,customer_id,site_id,vcenter_id,
                report_name,report_type,report_status,file_path,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (f"rep-{index}", run_id, "cust-env", "site-env", vcenter,
                "missing", "json", "success", str(tmp_path / f"missing-{index}.json"), "2026", "2026"))
        conn.commit()
        expected = HistoryComparisonBuilder().build(conn)
    service = InspectionService(config_path=tmp_path / "config.json")
    import vstacklens.application.caliber_reader as reader
    original = reader.load_run
    calls = []
    def counted(path, run_id):
        calls.append(run_id)
        return original(path, run_id)
    monkeypatch.setattr(reader, "load_run", counted)
    first = service.get_history_comparison(db)
    second = service.get_history_comparison(db)
    assert asdict(first) == asdict(service._history_comparison_from_dict(expected)) == asdict(second)
    assert sorted(calls) == ["run-a1", "run-a2"]
    assert all(not (tmp_path / f"missing-{index}.json").exists() for index in (1, 2))


def test_history_cache_refreshes_after_database_change(tmp_path):
    db = _prepare_db(tmp_path)
    vcenter = "vc-vc-a.example"
    with connect(db) as conn:
        _add_run(conn, "run-a", vcenter, "2026-09-01T10:00:00+00:00", risks={"P1": 1})
        _add_vcenter_object(conn, "run-a", vcenter, UUID_A)
        conn.commit()
    service = InspectionService(config_path=tmp_path / "config.json")
    first = service.get_customer_caliber(db, "run-a")
    with connect(db) as conn:
        conn.execute("UPDATE inspection_runs SET risk_summary_json=? WHERE run_id=?",
                     (json.dumps({"P1": 2}), "run-a"))
        conn.commit()
    second = service.get_customer_caliber(db, "run-a")
    assert first["counts"]["P1"] == 1
    assert second["counts"]["P1"] == 2
    assert len(service._customer_caliber_cache) == 1
