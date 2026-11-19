"""F: crashes leave a local stack; ordinary exits leave no empty crash log."""
from datetime import datetime
import os
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.parametrize('child',[False,True])
@pytest.mark.parametrize('crash',[False,True])
def test_fault_handler_subprocess(tmp_path,child,crash):
    env=os.environ.copy();env.update(LOCALAPPDATA=str(tmp_path),XDG_DATA_HOME=str(tmp_path))
    code=f'from vstacklens.crash_diagnostics import enable_crash_diagnostics; enable_crash_diagnostics(child={child!r});'
    if crash:code+='import faulthandler;faulthandler._sigsegv()'
    result=subprocess.run([sys.executable,'-c',code],env=env,capture_output=True,timeout=20)
    logs=list(tmp_path.rglob('crash-*.log'))
    if crash:
        assert result.returncode != 0 and len(logs)==1
        assert 'child-' in logs[0].name if child else 'child-' not in logs[0].name
        text=logs[0].read_text(encoding='utf-8',errors='replace')
        assert 'Current thread' in text and '<string>' in text
    else:
        assert result.returncode == 0 and logs == []


def test_retention_only_deletes_owned_crash_logs(tmp_path):
    from vstacklens.crash_diagnostics import _retain_logs
    old=tmp_path/'crash-20200101.log';old.write_text('old')
    unowned=tmp_path/'customer.log';unowned.write_text('keep')
    for i in range(23):
        (tmp_path/f'crash-20261104-child-{i}.log').write_text('stack')
    _retain_logs(tmp_path,datetime(2026,11,4))
    assert not old.exists() and unowned.read_text()=='keep'
    assert len(list(tmp_path.glob('crash-*.log')))==20


def test_qt_messages_use_existing_log_and_are_deduplicated(tmp_path):
    env=os.environ.copy();env.update(LOCALAPPDATA=str(tmp_path),XDG_DATA_HOME=str(tmp_path))
    code='from vstacklens.crash_diagnostics import install_qt_message_logging; install_qt_message_logging();from PySide6.QtCore import qWarning;qWarning("SYN-Qt-warning");qWarning("SYN-Qt-warning")'
    result=subprocess.run([sys.executable,'-c',code],env=env,capture_output=True,timeout=30)
    assert result.returncode==0,result.stderr
    text=next(tmp_path.rglob('vstacklens-desktop.log')).read_text(encoding='utf-8')
    assert text.count('SYN-Qt-warning')==1
