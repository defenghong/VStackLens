"""One cooperative scheduler check thread; no widgets or GUI-thread DB reads."""
from pathlib import Path
import threading

from PySide6.QtCore import QThread, Signal

from vstacklens.application.batch_inspection import BatchInspectionService
from vstacklens.application.scheduled_inspection import ScheduledInspectionService
from vstacklens.db.schedule_store import ScheduleStore


class PlanRuntimeState:
    def __init__(self, path, service_factory=None, manager=None, *, report_dir_provider=None):
        self.path = Path(path).resolve()
        self.service_factory = service_factory
        self.report_dir_provider = report_dir_provider
        self.manager = manager
        self.lock = threading.RLock()
        self.retire_failed = False

    def service(self, create=False):
        with self.lock:
            if self.manager is None:
                if not create and not ScheduleStore.exists(self.path):
                    return None
                batch = BatchInspectionService(self.path, service_factory=self.service_factory)
                import inspect
                options = dict(batch_manager=batch)
                if 'report_dir_provider' in inspect.signature(ScheduledInspectionService).parameters:
                    options['report_dir_provider'] = self.report_dir_provider
                self.manager = ScheduledInspectionService(self.path, **options)
            return self.manager


def plan_snapshot(manager):
    plans = manager.store.plans()
    rows = []
    for plan in plans:
        occurrences = manager.store.occurrences(plan['schedule_id'])
        rows.append((occurrences[0] if occurrences else {}, manager.readiness(plan)))
    return plans, rows


class PlanRuntimeWorker(QThread):
    manager_ready = Signal(object, object)
    triggered = Signal(object, object, object)
    snapshot_ready = Signal(object, object, object)
    failed = Signal(str)

    def __init__(self, state, parent=None, *, interval=1.0):
        super().__init__(parent)
        self.state = state
        self.interval = interval
        self._stop_event = threading.Event()
        self._wake = threading.Event()
        self._snapshot = threading.Event()
        self._retire = False

    def request_snapshot(self):
        self._snapshot.set()
        self._wake.set()

    def request_cancel(self):
        self._stop_event.set()
        self._wake.set()

    def request_retire(self):
        self._retire = True
        self.request_cancel()

    def run(self):
        announced = None
        try:
            while not self._stop_event.is_set():
                try:
                    manager = self.state.service(create=False)
                    if self._stop_event.is_set():
                        break
                    if manager is not None:
                        if manager is not announced:
                            announced = manager
                            self.manager_ready.emit(self.state, manager)
                        plans = manager.store.plans()
                        if any(p['enabled'] for p in plans):
                            trigger = manager.tick()
                            if trigger is not None and not self._stop_event.is_set():
                                self.triggered.emit(self.state, manager, trigger)
                        if self._snapshot.is_set():
                            self._snapshot.clear()
                            plans, rows = plan_snapshot(manager)
                            if not self._stop_event.is_set():
                                self.snapshot_ready.emit(self.state, plans, rows)
                    elif self._snapshot.is_set():
                        self._snapshot.clear()
                        self.snapshot_ready.emit(self.state, [], [])
                except Exception:
                    self.failed.emit('计划检查未成功，未绕过保护启动；请检查本地数据库与计划设置。')
                self._wake.wait(self.interval)
                self._wake.clear()
        finally:
            manager = self.state.manager
            if self._retire and manager is not None:
                try:
                    manager.stop()
                    manager.finish_shutdown()
                except Exception:
                    self.state.retire_failed = True
                    self.failed.emit('计划停止记录未能完成，保留原占用；请检查本地数据库。')
