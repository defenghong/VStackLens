"""Local crash evidence for windowed Python and cache-writer processes."""
from __future__ import annotations

import atexit
from collections import OrderedDict
from datetime import datetime, timedelta
import faulthandler
import logging
import os
from pathlib import Path
import re
import sys
import threading
import time
import traceback

_stream = None
_path = None
_qt_handler = None
_recent = OrderedDict()
_LOG_NAME = re.compile(r'^crash-(\d{8})(?:-child-\d+)?\.log$')


def _safe_exception(exc_type, exc, tb, *, thread_name='主线程'):
    """Log location and reason class without potentially secret exception values."""
    frames = traceback.extract_tb(tb) if tb else []
    locations = ' <- '.join(f'{frame.filename}:{frame.lineno}:{frame.name}' for frame in frames)
    reason = ('操作超时' if isinstance(exc, TimeoutError) else
              '权限不足' if isinstance(exc, PermissionError) else
              '文件不存在' if isinstance(exc, FileNotFoundError) else
              '内存不足' if isinstance(exc, MemoryError) else
              '参数或数据无效' if isinstance(exc, ValueError) else
              '系统或文件操作失败' if isinstance(exc, OSError) else '未捕获的运行异常')
    logging.getLogger('vstacklens.exceptions').error(
        '未捕获异常 线程=%s 类型=%s 原因=%s 堆栈=%s', thread_name,
        getattr(exc_type, '__name__', 'Exception'), reason, locations,
    )


def install_exception_logging():
    """Record unhandled Python, Qt-slot and threading exceptions once."""
    from vstacklens.application.logging_config import configure_runtime_logging
    configure_runtime_logging()
    if getattr(sys.excepthook, '_vstacklens_hook', False):
        return
    def system_hook(exc_type, exc, tb):
        _safe_exception(exc_type, exc, tb)

    def thread_hook(args):
        _safe_exception(args.exc_type, args.exc_value, args.exc_traceback,
                        thread_name=getattr(args.thread, 'name', '后台线程'))

    system_hook._vstacklens_hook = True
    sys.excepthook = system_hook
    threading.excepthook = thread_hook


class UiHangWatchdog:
    """Observe Qt heartbeat from a background thread, without inspecting locals."""
    def __init__(self, *, threshold_seconds=0.5, thread_id=None, logger=None):
        if threshold_seconds <= 0:
            raise ValueError('卡顿阈值必须大于零')
        self.threshold = float(threshold_seconds)
        self.thread_id = thread_id or threading.main_thread().ident
        self.logger = logger or logging.getLogger('vstacklens.watchdog')
        self._lock = threading.Lock()
        self._last_pulse = time.monotonic()
        self._stalled_since = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name='vstacklens-ui-watchdog', daemon=True)

    def start(self):
        self._thread.start()
        return self

    def heartbeat(self):
        now = time.monotonic()
        with self._lock:
            stalled_since = self._stalled_since
            self._stalled_since = None
            self._last_pulse = now
        if stalled_since is not None:
            self.logger.warning('界面恢复：卡顿 %.3f 秒', now - stalled_since)

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.wait(min(0.1, self.threshold / 4)):
            now = time.monotonic()
            with self._lock:
                if self._stalled_since is not None or now - self._last_pulse <= self.threshold:
                    continue
                self._stalled_since = self._last_pulse
                duration = now - self._last_pulse
            frame = sys._current_frames().get(self.thread_id)
            locations = []
            while frame is not None:
                locations.append(f'{frame.f_code.co_filename}:{frame.f_lineno}:{frame.f_code.co_name}')
                frame = frame.f_back
            self.logger.warning('界面卡顿超过 %.3f 秒；主线程堆栈：%s', duration, ' <- '.join(locations))


def install_ui_watchdog(app, *, threshold_seconds=None):
    """Attach a configurable lightweight heartbeat to an existing QApplication."""
    from PySide6.QtCore import QTimer
    if threshold_seconds is None:
        try:
            threshold_seconds = float(os.environ.get('VSTACKLENS_UI_HANG_SECONDS', '0.5'))
            if not 0.1 <= threshold_seconds <= 60:
                raise ValueError
        except ValueError:
            threshold_seconds = 0.5
    watchdog = UiHangWatchdog(threshold_seconds=threshold_seconds).start()
    timer = QTimer(app)
    timer.setInterval(min(100, max(20, int(threshold_seconds * 250))))
    timer.timeout.connect(watchdog.heartbeat)
    timer.start()
    app.aboutToQuit.connect(watchdog.stop)
    app._vstacklens_watchdog = watchdog
    app._vstacklens_watchdog_timer = timer
    return watchdog


def instrument_qapplication(base, *, instance=None):
    """Create the normal Qt application and install diagnostics at construction."""
    class DiagnosticsApplication(base):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            install_ui_watchdog(self)
            if instance is not None:
                from vstacklens.application.single_instance import attach_activation_timer
                attach_activation_timer(self, instance)
            from PySide6.QtCore import QTimer
            QTimer.singleShot(0, _start_background_database_check)

    return DiagnosticsApplication


def _start_background_database_check():
    from vstacklens.application.paths import default_config_path, default_database_path
    from vstacklens.db.maintenance import start_integrity_check
    import json
    path = default_database_path()
    try:
        config_path = default_config_path()
        if config_path.is_file():
            config = json.loads(config_path.read_text(encoding='utf-8'))
            if isinstance(config, dict) and isinstance(config.get('db_path'), str) and config['db_path']:
                path = Path(config['db_path'])
    except (OSError, ValueError, TypeError):
        logging.getLogger('vstacklens.database_maintenance').warning('无法读取数据库路径，完整性检查使用默认路径。')
    start_integrity_check(path)


def _log_directory():
    if sys.platform.startswith('win'):
        return Path(os.environ.get('LOCALAPPDATA') or Path.home()/'AppData/Local')/'VStackLens/logs'
    if sys.platform == 'darwin':
        return Path.home()/'Library/Application Support/VStackLens/logs'
    return Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')/'VStackLens/logs'


def _retain_logs(directory, now=None):
    today = (now or datetime.now()).date()
    files = []
    for path in directory.glob('crash-*.log'):
        match = _LOG_NAME.fullmatch(path.name)
        if not match or path.is_symlink() or not path.is_file():
            continue
        try:
            date = datetime.strptime(match[1], '%Y%m%d').date()
            if date < today-timedelta(days=30):
                path.unlink()
            else:
                files.append((path.stat().st_mtime_ns,path))
        except (OSError,ValueError):
            continue
    for _,path in sorted(files,reverse=True)[20:]:
        try:
            path.unlink()
        except OSError:
            pass


def _close_crash_log():
    global _stream
    stream = _stream
    if stream is None:
        return
    _stream = None
    try:
        faulthandler.disable()
        stream.close()
        if _path is not None and _path.stat().st_size == 0:
            _path.unlink()
    except OSError:
        pass


def enable_crash_diagnostics(*, child=False):
    """Keep an append-only descriptor open until normal process termination."""
    global _stream, _path
    if _stream is not None:
        return _path
    directory = _log_directory()
    try:
        directory.mkdir(parents=True,exist_ok=True)
        suffix = f'-child-{os.getpid()}' if child else ''
        _path = directory/f'crash-{datetime.now():%Y%m%d}{suffix}.log'
        _stream = _path.open('ab',buffering=0)
        faulthandler.enable(file=_stream,all_threads=True)
        _retain_logs(directory)
        atexit.register(_close_crash_log)
        return _path
    except (OSError,RuntimeError):
        if _stream is not None:
            _stream.close()
            _stream = None
        return None


def _qt_message(mode, context, message):
    from PySide6.QtCore import QtMsgType
    levels = {QtMsgType.QtWarningMsg:logging.WARNING,QtMsgType.QtCriticalMsg:logging.ERROR,
              QtMsgType.QtFatalMsg:logging.CRITICAL}
    if mode not in levels:
        return
    now = time.monotonic(); key = (mode,str(message))
    previous = _recent.get(key)
    if previous is not None and now-previous < 60:
        return
    _recent[key] = now; _recent.move_to_end(key)
    while len(_recent)>256:
        _recent.popitem(last=False)
    logging.getLogger('vstacklens.qt').log(levels[mode],'%s',message)


def install_qt_message_logging():
    global _qt_handler
    if _qt_handler is None:
        from vstacklens.application.logging_config import configure_runtime_logging
        from PySide6.QtCore import qInstallMessageHandler
        configure_runtime_logging()
        _qt_handler = _qt_message
        qInstallMessageHandler(_qt_handler)
