"""Keep Qt's native application alive and release each test's native windows."""
from __future__ import annotations

from contextlib import contextmanager
import gc
import ipaddress
import logging
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

import pytest


@contextmanager
def _application_profile(parent, *, log_root=None):
    with TemporaryDirectory(prefix="profile-", dir=parent) as directory:
        root = Path(directory)
        local, roaming = root / "local", root / "roaming"
        local.mkdir()
        roaming.mkdir()
        with pytest.MonkeyPatch.context() as environment:
            environment.setenv("LOCALAPPDATA", str(local))
            environment.setenv("APPDATA", str(roaming))
            environment.setenv("XDG_DATA_HOME", str(local))
            yield
        # RotatingFileHandler keeps Windows log files open after a test.
        logger = logging.getLogger("vstacklens")
        log_roots = (root,) if log_root is None else (root, log_root)
        for handler in logger.handlers[:]:
            if isinstance(handler, logging.FileHandler) and any(
                Path(handler.baseFilename).is_relative_to(log_dir) for log_dir in log_roots
            ):
                logger.removeHandler(handler)
                handler.close()


@pytest.fixture(scope="session", autouse=True)
def session_app_data(tmp_path_factory):
    """Protect session fixtures, including the shared Qt application."""
    with _application_profile(tmp_path_factory.getbasetemp()):
        yield


@pytest.fixture(autouse=True)
def isolated_app_data(tmp_path, tmp_path_factory):
    """Give each test a disposable application profile."""
    # Some tests expect their own tmp_path to remain completely empty.
    with _application_profile(tmp_path_factory.getbasetemp(), log_root=tmp_path):
        yield


@pytest.fixture(autouse=True)
def word_automation_is_opt_in(monkeypatch):
    """Ordinary tests must never start Office; the live test overrides explicitly."""
    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'disabled')


@pytest.fixture(autouse=True)
def offline_network_only(monkeypatch):
    """Allow local test servers and mocks, never a real external environment."""
    original_connect = socket.socket.connect
    original_create_connection = socket.create_connection

    def local_only(address):
        host = str(address[0]) if isinstance(address, tuple) else ""
        if host.casefold() == "localhost":
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise OSError("Offline tests blocked an external network connection")

    def connect(sock, address):
        local_only(address)
        return original_connect(sock, address)

    def create_connection(address, *args, **kwargs):
        local_only(address)
        return original_create_connection(address, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket, "create_connection", create_connection)


@pytest.fixture(scope="session", autouse=True)
def qt_application_lifetime(session_app_data):
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        yield None
        return
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication(["VStackLens-tests", "-platform", "offscreen"])
    app.setQuitOnLastWindowClosed(False)
    yield app
    # The strong reference lives through all test teardown and native callbacks.
    app.processEvents()


@pytest.fixture(autouse=True)
def release_test_windows(qt_application_lifetime, isolated_app_data, monkeypatch):
    app = qt_application_lifetime
    if app is None:
        yield
        return
    from PySide6.QtCore import QCoreApplication, QEvent, QThread
    from shiboken6 import isValid
    from vstacklens.desktop.tray_runtime import TrayRuntimeMixin
    # General UI tests close windows for cleanup, not to answer a new human dialog.
    # Stage-four tests exercise the actual choice dialog separately.
    monkeypatch.setattr(TrayRuntimeMixin, "_choose_close_action", lambda self: ("exit", False))
    before = {id(widget) for widget in app.topLevelWidgets()}
    yield
    app.processEvents()
    for widget in app.topLevelWidgets():
        if id(widget) in before or not isValid(widget):
            continue
        if hasattr(widget, "_plan_manager") and hasattr(widget, "_begin_exit"):
            widget._begin_exit()
        for thread in widget.findChildren(QThread):
            if thread.isRunning():
                thread.requestInterruption()
                thread.quit()
                if not thread.wait(5000):
                    pytest.fail("GUI test left a live native thread; refusing unsafe destruction")
        widget.close()
        widget.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    app.processEvents()
    QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    gc.collect()

@pytest.fixture
def isolated_desktop_settings(tmp_path, monkeypatch):
    """Keep font/form tests independent of saved config and production HCL seeding."""
    from test_desktop_theme_switch import TinyUpgrade
    from vstacklens.application.upgrade_compat_service import UpgradeCompatService

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    for name in ("ensure_isolated_database", "hcl_data_status", "supported_releases"):
        monkeypatch.setattr(UpgradeCompatService, name, getattr(TinyUpgrade, name))
