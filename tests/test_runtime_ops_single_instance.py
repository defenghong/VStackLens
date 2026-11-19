import os
import subprocess
import sys
import time
from uuid import uuid4


def test_second_process_notifies_first_without_starting_another_instance():
    from vstacklens.application.single_instance import WindowsSingleInstance
    namespace = 'test-' + uuid4().hex
    first = WindowsSingleInstance(namespace)
    assert first.primary
    try:
        code = ('from vstacklens.application.single_instance import WindowsSingleInstance; '
                f'instance=WindowsSingleInstance({namespace!r}); '
                'print("primary=" + str(instance.primary)); instance.close()')
        result = subprocess.run([sys.executable, '-c', code], env=os.environ.copy(),
                                capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stderr
        assert 'primary=False' in result.stdout
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not first.activation_requested():
            time.sleep(.02)
        assert time.monotonic() < deadline
    finally:
        first.close()


def test_activation_is_applied_on_qt_event_loop(tmp_path):
    env = os.environ.copy()
    env['QT_QPA_PLATFORM'] = 'offscreen'
    code = '''
from PySide6.QtWidgets import QApplication, QWidget
from PySide6.QtCore import QTimer
from vstacklens.application.single_instance import attach_activation_timer
app=QApplication([])
class MainWindow(QWidget):
    def __init__(self): super().__init__(); self.calls=[]
    def showNormal(self): self.calls.append('show'); super().showNormal()
    def raise_(self): self.calls.append('raise'); super().raise_()
    def activateWindow(self): self.calls.append('activate'); super().activateWindow()
class Instance:
    sent=False
    def activation_requested(self):
        if self.sent: return False
        self.sent=True; return True
    def close(self): pass
window=MainWindow();window.show();window.hide()
attach_activation_timer(app,Instance())
QTimer.singleShot(500,app.quit)
app.exec()
assert window.calls == ['show','raise','activate'], window.calls
'''
    result = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
