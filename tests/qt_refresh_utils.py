"""Wait for real desktop refresh callbacks without assuming synchronous UI reads."""
from __future__ import annotations

import time

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication


def wait_for_refresh(window, app=None, timeout=15):
    app = app or QApplication.instance()
    deadline = time.monotonic() + timeout
    app.processEvents()
    while (window._data_refresh_worker is not None or window._data_refresh_pending is not None
           or window._data_refresh_scheduled) and time.monotonic() < deadline:
        QTest.qWait(10)
        # Let background Python workers run between native Qt waits. Keep the
        # same wall-clock deadline and every completion assertion below.
        time.sleep(.001)
        app.processEvents()
    assert window._data_refresh_worker is None
    assert window._data_refresh_pending is None and not window._data_refresh_scheduled
    assert window._data_refresh_last is not None, window._dashboard_loading_label.text()


def wait_for_exit(window, app=None, timeout=15):
    app = app or QApplication.instance()
    deadline = time.monotonic() + timeout
    while not window._exit_ready and time.monotonic() < deadline:
        QTest.qWait(10)
        time.sleep(.001)
        app.processEvents()
    assert window._exit_ready and not window._active_workers()
