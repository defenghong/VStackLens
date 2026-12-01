"""Runtime diagnostics use real Qt callbacks and never inspect frame locals."""
import os
import subprocess
import sys
from pathlib import Path


def test_qt_watchdog_reports_one_stack_and_recovery(tmp_path):
    env = os.environ.copy()
    env.update(LOCALAPPDATA=str(tmp_path), XDG_DATA_HOME=str(tmp_path), QT_QPA_PLATFORM='offscreen')
    code = '''
import time
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from vstacklens.application.logging_config import configure_runtime_logging
from vstacklens.crash_diagnostics import install_ui_watchdog
configure_runtime_logging()
app = QApplication([])
install_ui_watchdog(app, threshold_seconds=0.25)
def blocked():
    time.sleep(0.65)
QTimer.singleShot(150, blocked)
QTimer.singleShot(1200, app.quit)
app.exec()
'''
    result = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True,
                            encoding='utf-8', errors='replace', timeout=20)
    assert result.returncode == 0, result.stderr
    text = next(tmp_path.rglob('vstacklens-desktop.log')).read_text(encoding='utf-8')
    assert text.count('主线程堆栈') == 1
    assert text.count('界面恢复：卡顿') == 1
    assert ':blocked' in text


def test_application_construction_installs_watchdog_and_async_check(tmp_path):
    env = os.environ.copy()
    env.update(LOCALAPPDATA=str(tmp_path), XDG_DATA_HOME=str(tmp_path), QT_QPA_PLATFORM='offscreen')
    code = '''
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from vstacklens.crash_diagnostics import instrument_qapplication
Application = instrument_qapplication(QApplication)
app = Application([])
assert app._vstacklens_watchdog_timer.isActive()
QTimer.singleShot(100, app.quit)
app.exec()
'''
    result = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True,
                            encoding='utf-8', errors='replace', timeout=20)
    assert result.returncode == 0, result.stderr


def test_unhandled_thread_and_qt_slot_exceptions_are_logged_without_assigned_secret(tmp_path):
    env = os.environ.copy()
    env.update(LOCALAPPDATA=str(tmp_path), XDG_DATA_HOME=str(tmp_path), QT_QPA_PLATFORM='offscreen')
    code = '''
import threading
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from vstacklens.crash_diagnostics import install_exception_logging
install_exception_logging()
app = QApplication([])
def fail():
    raise ValueError("synthetic-secret")
thread = threading.Thread(target=fail, name="synthetic-worker")
thread.start()
thread.join()
QTimer.singleShot(10, fail)
QTimer.singleShot(100, app.quit)
app.exec()
'''
    result = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True,
                            encoding='utf-8', errors='replace', timeout=20)
    assert result.returncode == 0, result.stderr
    text = next(tmp_path.rglob('vstacklens-desktop.log')).read_text(encoding='utf-8')
    assert 'synthetic-worker' in text and text.count('ValueError') == 2
    assert 'synthetic-secret' not in text
    assert text.count('未捕获异常') == 2


def test_repeated_progress_still_reaches_callback_but_is_logged_once(monkeypatch):
    from vstacklens.application import inspection_service as module

    messages = []
    monkeypatch.setattr(module.LOGGER, 'info', lambda *args: messages.append(args))
    service = module.InspectionService()
    updates = []
    events = [
        ('run_id:first', 0),
        ('building_vm_objects', 58),
        ('building_vm_objects:0/142', 58),
        ('building_vm_objects', 58),
        ('building_vm_objects:0/142', 58),
        ('building_vm_objects:1/142', 58),
        ('building_vm_objects:1/142', 59),
        ('run_id:second', 0),
        ('building_vm_objects', 58),
    ]
    for stage, percent in events:
        service._set_progress(stage, percent, updates.append)
    assert len(updates) == len(events)
    assert [args[1:] for args in messages] == [
        ('run_id:first', 0, 'first'),
        ('building_vm_objects', 58, 'first'),
        ('building_vm_objects:0/142', 58, 'first'),
        ('building_vm_objects:1/142', 58, 'first'),
        ('building_vm_objects:1/142', 59, 'first'),
        ('run_id:second', 0, 'second'),
        ('building_vm_objects', 58, 'second'),
    ]


def test_collector_failure_logs_actual_substage_without_password(tmp_path, monkeypatch, caplog):
    from vstacklens.application import inspection_runner as module
    from vstacklens.application.inspection_runner import InspectionRunner, VCenterRunRequest
    from types import SimpleNamespace
    from pathlib import Path
    import pytest

    class Collector:
        def __init__(self, *args):
            pass
        def precheck(self):
            pass
        def collect(self, context, plan, progress=None):
            progress('building_vm_objects:1/3', 58)
            raise RuntimeError('offline bad synthetic-secret')

    runner = InspectionRunner(collector_factory=Collector)
    monkeypatch.setattr(runner, 'load_registry', lambda path: SimpleNamespace(executable_rules=[], rules=[]))
    request = VCenterRunRequest(db_path=tmp_path/'db.sqlite', rulepack_path=Path('.'),
                                report_dir=tmp_path/'reports', vcenter='offline.invalid',
                                username='reader', password='synthetic-secret')
    import logging
    monkeypatch.setattr(logging.getLogger('vstacklens'), 'propagate', True)
    with caplog.at_level('ERROR', logger=module.LOGGER.name), pytest.raises(RuntimeError):
        runner.run_vcenter(request, lambda *_: None)
    text = '\n'.join(record.getMessage() for record in caplog.records)
    assert 'building_vm_objects:1/3' in text and 'RuntimeError' in text
    assert 'synthetic-secret' not in text


def test_runtime_log_masks_registered_unlabelled_secret_and_encoded_forms(tmp_path):
    from urllib.parse import quote
    from vstacklens.application.logging_config import configure_runtime_logging, get_logger, register_redaction_secrets
    secret = 'SYNTHETIC credential +/'; encoded = quote(secret, safe='')
    register_redaction_secrets(secret)
    path = configure_runtime_logging(tmp_path / 'logs')
    get_logger('vstacklens.runtime_test').error('caught failure: %s; encoded=%s', secret, encoded)
    text = path.read_text(encoding='utf-8')
    assert secret not in text and encoded not in text and '[已隐藏]' in text
