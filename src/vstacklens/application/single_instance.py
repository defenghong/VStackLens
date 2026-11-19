"""Per-user Windows single-instance signal; no network or credential data."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import getpass
import hashlib
import sys


class WindowsSingleInstance:
    def __init__(self, namespace: str = 'VStackLens'):
        if sys.platform != 'win32':
            raise RuntimeError('当前系统不支持 Windows 单实例。')
        self._kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        k = self._kernel
        k.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k.CreateEventW.restype = wintypes.HANDLE
        k.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k.CreateMutexW.restype = wintypes.HANDLE
        k.SetEvent.argtypes = [wintypes.HANDLE]
        k.SetEvent.restype = wintypes.BOOL
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        identity = hashlib.sha256((namespace + '\0' + getpass.getuser()).encode('utf-8')).hexdigest()[:24]
        self._event = k.CreateEventW(None, False, False, 'Local\\VStackLens-event-' + identity)
        if not self._event:
            raise OSError('无法建立单实例通知事件。')
        ctypes.set_last_error(0)
        self._mutex = k.CreateMutexW(None, False, 'Local\\VStackLens-mutex-' + identity)
        already_exists = ctypes.get_last_error() == 183
        if not self._mutex:
            self.close()
            raise OSError('无法建立单实例标识。')
        self.primary = not already_exists
        if not self.primary and not k.SetEvent(self._event):
            self.close()
            raise OSError('无法通知已运行的窗口。')

    def activation_requested(self) -> bool:
        return self._kernel.WaitForSingleObject(self._event, 0) == 0

    def close(self):
        for key in ('_event', '_mutex'):
            handle = getattr(self, key, None)
            if handle:
                self._kernel.CloseHandle(handle)
                setattr(self, key, None)


def attach_activation_timer(app, instance):
    from PySide6.QtCore import QTimer
    timer = QTimer(app)
    timer.setInterval(200)
    pending = [False]

    def poll():
        pending[0] = instance.activation_requested() or pending[0]
        if not pending[0]:
            return
        windows = [w for w in app.topLevelWidgets() if w.isWindow() and
                   (w.isVisible() or type(w).__name__ in {'MainWindow', 'LoginWindow'})]
        if not windows:
            return
        window = next((w for w in windows if type(w).__name__ == 'MainWindow'), windows[0])
        window.showNormal()
        window.raise_()
        window.activateWindow()
        pending[0] = False

    timer.timeout.connect(poll)
    app.aboutToQuit.connect(instance.close)
    timer.start()
    app._vstacklens_instance_timer = timer
    return timer
