"""Measure the real desktop against a disposable SQLite backup (offline).

Example: python tools/measure_desktop_perf.py --name baseline-01
The base database must first be backed up into ROOT/base by backup_readonly.py.
Results contain local customer metadata and must stay on this computer.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from dataclasses import asdict, is_dataclass
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import sys
import time
import traceback

ROOT = Path(os.environ.get('VSTACKLENS_PERF_ROOT', r'<本机路径>'))


def prepare(name: str, reuse_local: str | None = None) -> tuple[Path, Path]:
    if not name or not name.replace('-', '').replace('_', '').isalnum():
        raise ValueError('Unsafe run name')
    if shutil.disk_usage(ROOT).free < 103 * 1024**3:
        raise RuntimeError('Insufficient D disk reserve')
    run = ROOT / 'runs' / name
    run.mkdir(parents=True, exist_ok=False)
    local = Path(reuse_local).resolve() if reuse_local else run / 'local'
    if reuse_local:
        allowed = (ROOT / 'runs').resolve()
        if local.name != 'local' or allowed not in local.parents:
            raise ValueError('Warm runs must reuse an isolated local directory in this batch')
    else:
        shutil.copytree(ROOT / 'base' / 'VStackLens', local / 'VStackLens')
    config_path = local / 'VStackLens' / 'config' / 'desktop_config.json'
    cfg = json.loads(config_path.read_text(encoding='utf-8-sig'))
    db = local / 'VStackLens' / 'data' / 'vstacklens-desktop.db'
    if reuse_local:
        if Path(cfg['db_path']).resolve() != db.resolve():
            raise ValueError('Reused config does not refer to its isolated database')
    else:
        cfg['db_path'] = str(db)
        config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding='utf-8')
    os.environ['LOCALAPPDATA'] = str(local)
    os.environ['APPDATA'] = str(run / 'roaming')
    temp = run / 'temp'
    temp.mkdir()
    os.environ['TEMP'] = str(temp)
    os.environ['TMP'] = str(temp)
    import tempfile
    tempfile.tempdir = str(temp)
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    return run, db


def deny_network(*args, **kwargs):
    raise RuntimeError('Network disabled during desktop measurement')


def json_value(value):
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, 'model_dump'):
        return value.model_dump(mode='json')
    raise TypeError(type(value).__name__)


def table_values(widget):
    return [[widget.item(r, c).text() if widget.item(r, c) else ''
             for c in range(widget.columnCount())] for r in range(widget.rowCount())]


def summarize_gaps(values):
    duration_ms = sum(values)
    timestamps = []
    elapsed = 0.0
    for gap in values:
        elapsed += gap
        if gap > 50:
            timestamps.append(elapsed)
    left = 0
    max_rolling = 0
    for right, moment in enumerate(timestamps):
        while moment - timestamps[left] >= 10000:
            left += 1
        max_rolling = max(max_rolling, right-left+1)
    sorted_values = sorted(values)
    over_50 = len(timestamps)
    return {'samples': len(values), 'max_ms': round(max(values, default=0), 3),
            'p95_ms': round(sorted_values[min(len(values)-1, int(len(values)*.95))], 3) if values else None,
            'duration_s': round(duration_ms/1000, 3), 'over_50ms': over_50,
            'over_50ms_per_10s': round(over_50*10000/duration_ms, 3) if duration_ms else None,
            'max_over_50ms_in_10s': max_rolling,
            'over_100ms': sum(x > 100 for x in values)}


def process_memory():
    class Counters(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD),
                    ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
                    ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
                    ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t), ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                    ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t),
                    ('PrivateUsage', ctypes.c_size_t)]
    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = (wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD)
    if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return {'working_set_bytes': counters.WorkingSetSize, 'peak_working_set_bytes': counters.PeakWorkingSetSize,
            'private_commit_bytes': counters.PrivateUsage, 'peak_commit_bytes': counters.PeakPagefileUsage}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--name', required=True)
    parser.add_argument('--trace', action='store_true', help='Record all thread stacks for stalled heartbeats')
    parser.add_argument('--future-plan', action='store_true', help='Enable one isolated plan due tomorrow, without credentials')
    parser.add_argument('--no-window-observer', action='store_true', help='Exclude the global Show/Hide observer from timing')
    parser.add_argument('--reuse-local', help='Reuse a previous isolated local directory for a warm start')
    parser.add_argument('--startup-timeout', type=float, default=180,
                        help='Observation deadline only; cold scale samples have no performance SLA')
    parser.add_argument('--change-one-task', action='store_true',
                        help='Revise only an old JSON report registration on the disposable DB')
    args = parser.parse_args()
    if args.startup_timeout <= 0:
        parser.error('--startup-timeout must be positive')
    run, db = prepare(args.name, args.reuse_local)
    socket.create_connection = deny_network
    socket.socket.connect = deny_network
    socket.socket.connect_ex = deny_network
    baseline_root = os.environ.get('VSTACKLENS_PERF_BASELINE_ROOT')
    if baseline_root:
        # An archived pre-change source tree is smaller than the actual work
        # tree. Route its legacy recursive manual search to the real source
        # root so the old startup scan sees the same directory tree.
        original_glob = Path.glob
        source_root = Path(baseline_root).resolve()
        real_root = Path(r'<本机路径>')

        def glob_with_original_manual_root(path, pattern, *args, **kwargs):
            if pattern == '**/*使用说明*' and path.resolve() == source_root:
                return original_glob(real_root, pattern, *args, **kwargs)
            return original_glob(path, pattern, *args, **kwargs)

        Path.glob = glob_with_original_manual_root

    from PySide6.QtCore import QObject, QEvent, QTimer, Qt
    from PySide6.QtWidgets import QApplication, QWidget
    from vstacklens.application.inspection_service import InspectionService
    from vstacklens.desktop.app import MainWindow, configure_chinese_font
    from vstacklens.desktop.theme import apply_application_theme
    from vstacklens.reports.customer_caliber import public_summary

    app = QApplication(['vstacklens-perf'])
    app.setQuitOnLastWindowClosed(False)
    configure_chinese_font(app)
    screen = app.primaryScreen()
    metrics = {'name': args.name, 'screen': {'logical_width': screen.size().width(),
               'logical_height': screen.size().height(), 'dpr': screen.devicePixelRatio()},
               'offline': True, 'events': [], 'page_switch_ms': {}, 'search_ms': {},
               'theme_ms': {}, 'heartbeat': {}, 'errors': [],
               'baseline_manual_scan_original_root': bool(baseline_root),
               'window_observer_enabled': not args.no_window_observer,
               'future_plan':args.future_plan, 'plan_timer_disabled':False,
               'cache_mode': 'warm' if args.reuse_local else 'cold',
               'local_directory': os.environ['LOCALAPPDATA'],
               'page_switch_to_ready_ms': {'first': {}, 'repeat': {}}}
    if (screen.size().width(), screen.size().height(), screen.devicePixelRatio()) != (1707, 960, 1.5):
        raise RuntimeError(f'Unexpected screen geometry: {metrics["screen"]}')
    start = time.perf_counter()

    class WindowEvents(QObject):
        def eventFilter(self, watched, event):
            if event.type() in (QEvent.Show, QEvent.Hide) and isinstance(watched, QWidget) and watched.isWindow():
                flags = watched.windowFlags()
                kind = watched.metaObject().className()
                allowed = kind in ('MainWindow', 'LoginWindow', 'QMenu', 'QTipLabel') or bool(flags & Qt.Popup == Qt.Popup) or bool(flags & Qt.ToolTip == Qt.ToolTip)
                metrics['events'].append({'event': 'show' if event.type() == QEvent.Show else 'hide',
                    'class': kind, 'object_name': watched.objectName(), 'width': watched.width(),
                    'height': watched.height(), 'time_s': round(time.perf_counter()-start, 6), 'allowed': allowed})
            return False

    filt = WindowEvents(app)
    if not args.no_window_observer:
        app.installEventFilter(filt)
    service = InspectionService()
    service.initialize_local_workspace()
    with sqlite3.connect(db) as conn:
        schedule_exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='inspection_schedules'").fetchone()
        if schedule_exists:
            conn.execute('UPDATE inspection_schedules SET enabled=0')
    if args.future_plan:
        from datetime import datetime,timedelta,timezone
        from vstacklens.application.batch_inspection import BatchSettings
        from vstacklens.application.scheduled_inspection import ScheduledInspectionService
        cfg = service.load_config()
        profiles = service.list_environment_archives(db)
        target = next(item for item in profiles if item.enabled and getattr(item,'product','vcenter')=='vcenter')
        manager = ScheduledInspectionService(db)
        plan = manager.save_plan(name='隔离计时未到期计划',environment_ids=[target.environment_id],
            settings=BatchSettings(db,cfg.report_output_dir,cfg.rulepack_path,cfg.report_title))
        with sqlite3.connect(db) as conn:
            conn.execute('UPDATE inspection_schedules SET next_fire_at=? WHERE schedule_id=?',
                ((datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),plan['schedule_id']))
    apply_application_theme(app, service.load_config().ui_theme)
    phase = ['startup']
    metrics['fingerprint_guard_timings'] = []
    original_guard = InspectionService.begin_fingerprint_guard
    def timed_guard(actual_service, *args, **kwargs):
        before = time.perf_counter()
        try:
            return original_guard(actual_service, *args, **kwargs)
        finally:
            proof = actual_service._fingerprint_guard or {}
            metrics['fingerprint_guard_timings'].append({
                'phase': phase[0], 'milliseconds': (time.perf_counter()-before)*1000,
                'level': proof.get('level'), 'changed_tasks': len(proof.get('changed_runs', []))})
    InspectionService.begin_fingerprint_guard = timed_guard
    gaps = {}
    last = [time.perf_counter()]
    trace_stop = None
    trace_thread = None
    if args.trace:
        import threading
        trace_stop = threading.Event()
        gui_thread = threading.get_ident()
        metrics['stall_samples'] = []

        def observe_stalls():
            while not trace_stop.wait(.02):
                delay = time.perf_counter() - last[0]
                if delay > .05 and len(metrics['stall_samples']) < 300:
                    frames = sys._current_frames()
                    names = {thread.ident:thread.name for thread in threading.enumerate()}
                    stacks, categories = {}, []
                    for ident,frame in frames.items():
                        if ident == threading.get_ident():
                            continue
                        stack = traceback.extract_stack(frame)
                        stacks[str(ident)] = {'name':names.get(ident,'Qt-worker'),'gui':ident==gui_thread,
                            'stack':[f'{x.filename}:{x.lineno}:{x.name}' for x in stack]}
                        if ident != gui_thread:
                            own = next((x for x in reversed(stack) if 'vstacklens' in x.filename.lower()),None)
                            if own:
                                categories.append(f'{own.filename}:{own.name}')
                    metrics['stall_samples'].append({'phase':phase[0],'delay_ms':round(delay*1000,2),
                        'threads':stacks,'background_categories':sorted(set(categories))})

        trace_thread = threading.Thread(target=observe_stalls, name='gui-stall-monitor', daemon=True)
        trace_thread.start()
    timer = QTimer()
    timer.setTimerType(Qt.PreciseTimer)
    timer.setInterval(10)

    def tick():
        now = time.perf_counter()
        gaps.setdefault(phase[0], []).append((now-last[0])*1000)
        last[0] = now

    timer.timeout.connect(tick)
    timer.start()
    login_verified = time.perf_counter()
    from vstacklens.desktop.data_refresh import DesktopRefreshWorker
    original_worker_run = DesktopRefreshWorker.run
    metrics['worker_timings'] = []
    def timed_worker(worker):
        began=time.perf_counter();started_phase=phase[0]
        try:return original_worker_run(worker)
        finally:metrics['worker_timings'].append({'phase':started_phase,'seconds':round(time.perf_counter()-began,6)})
    DesktopRefreshWorker.run = timed_worker
    window = MainWindow(service=service)
    original_fill=window._refresh_all_data_impl
    metrics['gui_fill_timings']=[]
    def timed_fill(result):
        began=time.perf_counter()
        try:return original_fill(result)
        finally:metrics['gui_fill_timings'].append({'phase':phase[0],'seconds':round(time.perf_counter()-began,6)})
    window._refresh_all_data_impl=timed_fill
    metrics['plan_timer_active'] = window._plan_timer.isActive()
    window.showMaximized()
    shown = time.perf_counter()
    metrics['login_to_show_s'] = round(shown-login_verified, 6)
    metrics['memory_at_show'] = process_memory()
    phase[0] = 'initial_refresh'
    last[0] = time.perf_counter()

    def settled():
        return not (window._data_refresh_worker or window._data_refresh_pending or window._data_refresh_scheduled
                    or getattr(window, '_report_scan_worker', None) or getattr(window, '_report_scan_pending', None))

    def fail(exc):
        metrics['errors'].append({'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()})
        finish()

    def later(fn, ms=0):
        def wrapped():
            try:
                fn()
            except Exception as exc:
                fail(exc)
        QTimer.singleShot(ms, wrapped)

    def wait_initial():
        if window._overview is not None and 'show_to_main_ready_s' not in metrics:
            metrics['show_to_main_ready_s'] = round(time.perf_counter()-shown, 6)
        if window._overview is None or not settled():
            if time.perf_counter()-shown > args.startup_timeout:
                raise TimeoutError('Initial refresh did not finish')
            later(wait_initial, 20)
            return
        if window._data_refresh_last is None:
            raise RuntimeError('Initial refresh did not deliver a complete result')
        metrics['show_to_trend_ready_s'] = round(time.perf_counter()-shown, 6)
        phase[0] = 'idle'
        last[0] = time.perf_counter()
        later(start_switches, 6000)

    module_names = [item.module_id for item in window.module_descriptors]
    modules = [(iteration, name) for iteration in ('first', 'repeat') for name in module_names]
    def start_switches():
        phase[0] = 'switch'
        next_switch()

    def next_switch():
        if not modules:
            later(other_actions)
            return
        iteration, name = modules.pop(0)
        before = time.perf_counter()
        window.go_to_module(name)
        if iteration == 'first':
            metrics['page_switch_ms'][name] = round((time.perf_counter()-before)*1000, 3)
        if name == 'report_center' and window.report_list.rowCount():
            html_row = next((r for r in range(window.report_list.rowCount())
                             if window.report_list.item(r, 3) is not None
                             and 'HTML' in window.report_list.item(r, 3).text()), 0)
            window.report_list.setCurrentCell(html_row, 0)
        def page_ready():
            metrics['page_switch_to_ready_ms'][iteration][name] = round((time.perf_counter()-before)*1000, 3)
            later(next_switch, 800)
        later(page_ready)

    def other_actions():
        phase[0] = 'other'
        for module, attr in (('risk_center', 'risk_keyword_input'), ('asset_center', 'asset_search_input'), ('report_center', 'report_search_input')):
            window.go_to_module(module)
            edit = getattr(window, attr)
            durations = []
            for text in ('a', 'ab', 'abc', ''):
                before = time.perf_counter()
                edit.setText(text)
                durations.append(round((time.perf_counter()-before)*1000, 3))
            metrics['search_ms'][module] = durations
        for theme in ('dark', 'light', 'dark'):
            metrics.setdefault('theme_background_workers',[]).append([
                name for name in ('_data_refresh_worker','_report_scan_worker','_upgrade_status_worker','plan_tick_worker')
                if getattr(window,name,None) is not None and getattr(window,name).isRunning()])
            before = time.perf_counter()
            apply_application_theme(app, theme)
            metrics['theme_ms'].setdefault(theme, []).append(round((time.perf_counter()-before)*1000, 3))
        # The global Show/Hide event observer can itself add overhead to Qt's
        # stylesheet repolishing. Keep the required observed timings above and
        # also record the same operation without this diagnostic observer.
        if not args.no_window_observer:
            app.removeEventFilter(filt)
            metrics['theme_without_observer_ms'] = {}
            for theme in ('light', 'dark'):
                before = time.perf_counter()
                apply_application_theme(app, theme)
                metrics['theme_without_observer_ms'][theme] = round((time.perf_counter()-before)*1000, 3)
            app.installEventFilter(filt)
        apply_application_theme(app, 'light')
        window.showNormal()
        before = time.perf_counter()
        for i in range(20):
            window.resize(1300+i*2, 700+i)
        metrics['resize_total_ms'] = round((time.perf_counter()-before)*1000, 3)
        metrics['resize_mean_ms'] = round(metrics['resize_total_ms']/20, 3)
        window.showMaximized()
        window.go_to_module('dashboard')
        later(wait_before_change, 100)

    def wait_before_change():
        if not settled():
            later(wait_before_change, 50)
            return
        with sqlite3.connect(db) as conn:
            if args.change_one_task:
                # The same original task exists in all three cohorts. This
                # technical revision changes no observations or visible time.
                row = conn.execute("SELECT report_id,run_id FROM reports WHERE report_type='json' "
                                   "AND report_status='success' ORDER BY rowid LIMIT 1").fetchone()
                if row is None:
                    raise RuntimeError('No JSON registration for the one-task probe')
                conn.execute("UPDATE reports SET updated_at=COALESCE(updated_at,'') || ' ' WHERE report_id=?", (row[0],))
                metrics['changed_task'] = row[1]
            else:
                version = conn.execute('PRAGMA user_version').fetchone()[0]
                conn.execute(f'PRAGMA user_version={version+1}')
        phase[0] = 'database_refresh'
        last[0] = time.perf_counter()
        metrics['database_refresh_started_s'] = time.perf_counter()
        window._refresh_all_data()
        later(wait_after_change, 50)

    def wait_after_change():
        if not settled():
            later(wait_after_change, 50)
            return
        metrics['database_refresh_cached_s'] = round(time.perf_counter()-metrics.pop('database_refresh_started_s'), 6)
        phase[0] = 'capture'
        later(capture)

    def capture():
        dashboard = window._overview
        snap = {'dashboard': {'health': dashboard.health_status, 'risk_summary': dashboard.risk_summary,
                'asset_summary': dashboard.asset_summary, 'top_risks': dashboard.top_risks,
                'customer_public_summary': public_summary(dashboard.customer_caliber),
                'task_status': dashboard.run_status}, 'risk_trend': dashboard.risk_trend,
                'risk_table': table_values(window.risk_list), 'report_table': [row[:4] for row in table_values(window.report_list)],
                'history_comparison': window._history_comparison, 'runs': {}}
        with sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True) as conn:
            run_ids = [r[0] for r in conn.execute('SELECT run_id FROM inspection_runs ORDER BY run_id')]
        # Walking full payloads here used to evict the active view from the
        # 200 MiB disk LRU and poison the *next* warm-start measurement. Verify
        # every summary against its source proof without touching full payloads.
        # N-06 separately compares every task with an independent uncached read.
        fresh = InspectionService()
        if not fresh.begin_fingerprint_guard(db, batch=True):
            raise RuntimeError('Cannot prove the semantic capture current')
        try:
            for run_id in run_ids:
                snap['runs'][run_id] = fresh.get_customer_caliber_summary(db, run_id)
            if not fresh.validate_fingerprint_guard():
                raise RuntimeError('Source changed during semantic capture')
        finally:
            fresh.end_fingerprint_guard()
        from vstacklens.application.caliber_reader import load_run
        start_run = time.perf_counter()
        independent = public_summary(load_run(db, dashboard.run_id))
        metrics['single_run_reconstruction_s'] = round(time.perf_counter()-start_run, 6)
        if independent != snap['runs'][dashboard.run_id]:
            raise RuntimeError('Latest summary differs from independent reconstruction')
        metrics['semantic_capture'] = 'All source-verified summaries; latest also independently rebuilt; all-task uncached checks are recorded by N-06'
        (run / 'semantics.json').write_text(json.dumps(snap, ensure_ascii=False, sort_keys=True, indent=2, default=json_value), encoding='utf-8')
        finish()

    def finish():
        timer.stop()
        if trace_stop:
            trace_stop.set()
        if trace_thread:
            trace_thread.join(timeout=1)
        metrics['heartbeat'] = {key: summarize_gaps(values) for key, values in gaps.items()}
        metrics['unexpected_show_count'] = (None if args.no_window_observer else
            sum(1 for e in metrics['events'] if e['event'] == 'show' and not e['allowed']))
        metrics['elapsed_s'] = round(time.perf_counter()-start, 3)
        metrics['memory_at_finish'] = process_memory()
        def close_when_cache_ready():
            if getattr(window,'_caliber_write_worker',None) is not None or getattr(window,'_caliber_write_pending',{}):
                QTimer.singleShot(50,close_when_cache_ready)
                return
            cache = Path(os.environ['LOCALAPPDATA'])/'VStackLens/cache/caliber'
            metrics['disk_cache_bytes'] = sum(path.stat().st_size for path in cache.rglob('*') if path.is_file())
            (run / 'measurement.json').write_text(json.dumps(metrics,ensure_ascii=False,indent=2),encoding='utf-8')
            window._begin_exit()
            def wait_exit():
                if window._exit_ready:
                    app.quit()
                else:
                    QTimer.singleShot(50,wait_exit)
            wait_exit()
        close_when_cache_ready()

    later(wait_initial, 10)
    app.exec()
    print(json.dumps({'run': str(run), 'errors': metrics['errors'], 'login_to_show_s': metrics.get('login_to_show_s'),
                      'show_to_main_ready_s': metrics.get('show_to_main_ready_s'),
                      'unexpected_show_count': metrics.get('unexpected_show_count')}, ensure_ascii=False))
    return 1 if metrics['errors'] else 0


if __name__ == '__main__':
    from multiprocessing import freeze_support
    freeze_support()
    sys.exit(main())
