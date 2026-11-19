"""Explicit offline diagnostics for a disposable profile, including frozen builds.

This entry never runs during normal startup or in a multiprocessing child.
It uses the production windows/workers without connecting to an environment.
"""
from pathlib import Path
import json
import os
import socket
import sqlite3
import sys
import time


def run(configuration):
    path=Path(configuration).resolve(strict=True)
    options=json.loads(path.read_text(encoding='utf-8'))
    root=path.parent
    local=Path(os.environ['LOCALAPPDATA']).resolve()
    actual_local=(Path(os.environ['USERPROFILE'])/'AppData/Local').resolve()
    if local==actual_local or actual_local in local.parents or root not in local.parents:
        raise ValueError('Offline diagnostics require a disposable LOCALAPPDATA below the diagnostic directory')
    if options.get('mode') == 'crash_record_test':
        # This module is explicitly excluded from formal builds.
        import faulthandler
        from vstacklens.crash_diagnostics import enable_crash_diagnostics
        enable_crash_diagnostics()
        faulthandler._sigsegv()
    config=local/'VStackLens/config/desktop_config.json'
    stored=json.loads(config.read_text(encoding='utf-8-sig'))
    db=Path(stored['db_path']).resolve(strict=True)
    if local not in db.parents:raise ValueError('The diagnostic database must be in the disposable profile')
    import ipaddress
    original_connect=socket.socket.connect
    original_connect_ex=socket.socket.connect_ex
    original_resolve=socket.getaddrinfo
    def permitted(address):
        host=str(address[0]) if isinstance(address,tuple) else ''
        if host.casefold()=='localhost':return
        try:
            if ipaddress.ip_address(host).is_loopback:return
        except ValueError:pass
        raise OSError('Offline diagnostics block external connections')
    def connect(sock,address):permitted(address);return original_connect(sock,address)
    def connect_ex(sock,address):permitted(address);return original_connect_ex(sock,address)
    def resolve(host,*args,**kwargs):permitted((host,0));return original_resolve(host,*args,**kwargs)
    socket.socket.connect=connect;socket.socket.connect_ex=connect_ex;socket.getaddrinfo=resolve
    from PySide6.QtCore import QTimer,Qt
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication,QScrollArea
    from vstacklens.application import InspectionService
    from vstacklens.application.logging_config import configure_runtime_logging
    from vstacklens.desktop.app import MainWindow,configure_chinese_font
    from vstacklens.desktop.theme import apply_application_theme
    from vstacklens.desktop.windowing import app_icon_path
    from vstacklens.reports.customer_caliber import public_summary
    from vstacklens.desktop.data_refresh import DesktopRefreshWorker
    configure_runtime_logging()
    app=QApplication(['VStackLens-offline-acceptance']);app.vstacklens_owns_event_loop=True
    app.setQuitOnLastWindowClosed(False);app.setWindowIcon(QIcon(str(app_icon_path())))
    configure_chinese_font(app)
    service=InspectionService();service.initialize_local_workspace()
    with sqlite3.connect(db) as conn:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='inspection_schedules'").fetchone():
            conn.execute('UPDATE inspection_schedules SET enabled=0')
    apply_application_theme(app,service.load_config().ui_theme)
    started=time.perf_counter();phase=['startup'];last=[started];gaps={};screens=root/'screenshots';screens.mkdir(exist_ok=True)
    result={'frozen':bool(getattr(sys,'frozen',False)),'executable':sys.executable,'db':str(db),
            'offline':True,'workers':[],'screenshots':[],'errors':[],'mode':options.get('mode','normal')}
    screen=app.primaryScreen()
    result['screen']={'logical_width':screen.size().width(),'logical_height':screen.size().height(),'dpr':screen.devicePixelRatio()}
    if (screen.size().width(),screen.size().height(),screen.devicePixelRatio())!=(1707,960,1.5):
        raise RuntimeError('Offline acceptance requires the actual 2560x1440 @150% screen')
    original=DesktopRefreshWorker.run
    def timed(worker):
        began=time.perf_counter();label=phase[0]
        try:return original(worker)
        finally:result['workers'].append({'phase':label,'seconds':time.perf_counter()-began})
    DesktopRefreshWorker.run=timed
    timer=QTimer();timer.setTimerType(Qt.PreciseTimer);timer.setInterval(10)
    def heartbeat():
        now=time.perf_counter();gaps.setdefault(phase[0],[]).append((now-last[0])*1000);last[0]=now
    timer.timeout.connect(heartbeat);timer.start()
    window=MainWindow(service=service);window.showMaximized();shown=time.perf_counter()
    result['constructor_s']=shown-started;result['plan_timer_active']=window._plan_timer.isActive()
    phase[0]='initial_refresh';last[0]=shown
    def write():
        (root/'result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    def later(callback,ms=50):
        def safe():
            try:callback()
            except Exception as exc:
                result['errors'].append(type(exc).__name__+': '+str(exc));write();window._begin_exit()
        QTimer.singleShot(ms,safe)
    def settled():
        return (window._data_refresh_last is not None
                and not (window._data_refresh_worker or window._data_refresh_pending or window._data_refresh_scheduled
                         or getattr(window,'_report_scan_worker',None) or getattr(window,'_report_scan_pending',None)))
    def picture(label,widget=None):
        target=screens/(label+'.png');(widget or window).grab().save(str(target))
        result['screenshots'].append(str(target))
    def check_initial():
        if window._overview is not None and window._overview.has_data and 'main_content_s' not in result:
            result['main_content_s']=time.perf_counter()-shown
        writer=getattr(window,'_caliber_write_worker',None)
        cache_root=local/'VStackLens/cache/caliber'
        published=any(p.name!='_fingerprints.json' for p in cache_root.rglob('*.json'))
        if options.get('mode')=='close_during_write' and writer is not None and writer.isRunning() and published:
            result['closed_during_cache_worker']=True;result['close_requested_s']=time.perf_counter()-shown
            result['cache_output_observed_before_close']=True
            write();window._begin_exit();return
        if not settled():later(check_initial);return
        result['all_data_s']=time.perf_counter()-shown
        result['public_summary']=public_summary(window._overview.customer_caliber)
        result['certificate_rows']=window._desktop_certificate_details()
        result['initial_heartbeat']=gaps.get('initial_refresh',[])
        if options.get('mode')=='close_during_write':
            # The refresh may settle before the zero-delay writer-start slot
            # runs. Keep observing pending/spawn/write instead of closing early.
            later(check_initial,20);return
        phase[0]='idle';last[0]=time.perf_counter();write();later(change_database,6000)
    def change_database():
        result['idle_heartbeat']=gaps.get('idle',[])
        with sqlite3.connect(db) as conn:
            version=conn.execute('PRAGMA user_version').fetchone()[0];conn.execute(f'PRAGMA user_version={version+1}')
        phase[0]='database_refresh';last[0]=time.perf_counter();result['change_started']=last[0]
        window._refresh_all_data();later(after_change)
    def after_change():
        if not settled():later(after_change);return
        result['database_refresh_s']=time.perf_counter()-result.pop('change_started')
        result['database_heartbeat']=gaps.get('database_refresh',[]);phase[0]='visual';write()
        if options.get('screenshots',True):later(dashboard_picture)
        else:later(finish)
    def dashboard_picture():
        window.go_to_module('dashboard')
        for name in ('certificate_fold',):
            fold=getattr(window,name,None)
            if fold is not None and fold.body.isHidden():fold.toggle.click()
        later(certificate_picture,800)
    def reveal_certificate():
        parent=window.dashboard_certificate_list.parentWidget()
        while parent:
            if isinstance(parent,QScrollArea):parent.verticalScrollBar().setValue(parent.verticalScrollBar().maximum());break
            parent=parent.parentWidget()
    def certificate_picture():
        picture('01-home');reveal_certificate();later(details_picture,500)
    def details_picture():
        picture('02-certificate-card')
        window._toggle_certificate_detail()
        later(details_scrolled,500)
    def details_scrolled():
        reveal_certificate()
        detail=window.dashboard_certificate_detail
        text=detail.toPlainText();position=text.find('到期日期：')
        if position>=0:
            end=text.find('\n\n',position)
            cursor=detail.textCursor();cursor.setPosition(end if end>=0 else len(text))
            detail.setTextCursor(cursor);detail.ensureCursorVisible()
        later(dark_picture,300)
    def dark_picture():
        picture('03-certificate-detail');window._toggle_certificate_detail()
        apply_application_theme(app,'dark');reveal_certificate();later(risk_picture,800)
    def risk_picture():
        picture('04-certificate-dark');apply_application_theme(app,'light');window.go_to_module('risk_center')
        later(failure_start,800)
    def failure_start():
        picture('05-risk-center');window.go_to_module('inspection_center');window.inspection_pages.setCurrentIndex(1)
        window.vcenter_input.setText('127.0.0.1:1');window.username_input.setText('offline-fixture');window.password_input.setText('offline-only')
        window._start_connection_test();later(failure_end)
    def failure_end():
        if window._connection_test_worker is not None:later(failure_end);return
        result['connection_failure']={'stage':window.stage_label.text(),'reason':window.status_label.text(),
                                      'diagnostic':window._last_connection_diagnostic}
        later(nsx_picture,600)
    def nsx_picture():
        picture('06-connection-failure');window.product_scope_checks['nsx'].setChecked(True)
        window.product_scope_checks['avi'].setChecked(True);window.product_connection_tabs.setCurrentIndex(1)
        later(reveal_nsx,600)
    def reveal_progress():
        parent=window.stage_label.parentWidget()
        while parent:
            if isinstance(parent,QScrollArea):parent.ensureWidgetVisible(window.stage_label,0,120);break
            parent=parent.parentWidget()
    def reveal_nsx():
        reveal_progress();later(avi_picture,300)
    def avi_picture():
        picture('07-nsx');result['nsx_view']={'target':window.current_object_label.text(),'stage':window.stage_label.text()}
        window.product_connection_tabs.setCurrentIndex(2);later(reveal_avi,600)
    def reveal_avi():
        reveal_progress();later(tray_picture,300)
    def tray_picture():
        picture('08-avi');result['avi_view']={'target':window.current_object_label.text(),'stage':window.stage_label.text()}
        result['tray_visible']=window._tray_available();write();later(finish,int(options.get('hold_seconds',1)*1000))
    def finish():
        if getattr(window,'_caliber_write_worker',None) is not None or getattr(window,'_caliber_write_pending',{}):
            later(finish);return
        result['close_requested_s']=time.perf_counter()-shown;write();window._begin_exit()
    def timeout():
        result['errors'].append('Offline diagnostic timeout');write();window._begin_exit()
    later(check_initial);QTimer.singleShot(180000,timeout)
    app.exec();timer.stop()
    result['exit_ready']=window._exit_ready;result['total_s']=time.perf_counter()-started
    cache=local/'VStackLens/cache/caliber'
    result['cache_files']=[{'name':p.name,'bytes':p.stat().st_size} for p in cache.rglob('*') if p.is_file()]
    result['temporary_cache_files']=[str(p) for p in cache.rglob('.caliber-*.tmp')]
    write()
    return 0 if result['exit_ready'] and not result['errors'] else 1
