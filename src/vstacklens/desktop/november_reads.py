"""Small on-demand local reads; never execute database readers in GUI slots."""
from PySide6.QtCore import QThread, Signal


class LocalReadWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, reader, parent=None):
        super().__init__(parent)
        self.reader = reader

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        try:
            result = self.reader()
            if not self.isInterruptionRequested():
                self.completed.emit(result)
        except Exception:
            self.failed.emit('本地记录读取失败')
        finally:
            self.reader = None


def start_read(window, reader, completed, failed, *, on_finished=None):
    worker = LocalReadWorker(reader, window)
    window.__dict__.setdefault('_nov_read_workers', []).append(worker)
    database = window._db_path().resolve()
    epoch = getattr(window, '_database_epoch', 0)
    def current():
        return not getattr(window, '_batch_closing', False) and window._db_path().resolve() == database and getattr(window, '_database_epoch', 0) == epoch
    worker.completed.connect(lambda result: completed(result) if current() else None)
    worker.failed.connect(lambda message: failed(message) if current() else None)
    def finished():
        window._nov_read_workers.remove(worker)
        worker.deleteLater()
        if on_finished is not None:
            on_finished()
    worker.finished.connect(finished)
    worker.start()
    return worker
