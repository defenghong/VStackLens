from __future__ import annotations

import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait


class CollectionStopped(RuntimeError):
    pass


class VCenterLimiter:
    """One limit shared by DiagnosticManager and performance batches."""
    def __init__(self, limit=4, *, slow_seconds=5.0, clock=time.monotonic):
        self.maximum = max(1, int(limit))
        self.limit = self.maximum
        self.slow_seconds = slow_seconds
        self.clock = clock
        self.active = self.peak = self.errors = self.fast_successes = 0
        self.changes = []
        self.condition = threading.Condition()

    def call(self, action, *, stop=lambda: None):
        with self.condition:
            while self.active >= self.limit:
                reason = stop()
                if reason:
                    raise CollectionStopped(reason)
                self.condition.wait(0.05)
            reason = stop()
            if reason:
                raise CollectionStopped(reason)
            self.active += 1
            self.peak = max(self.peak, self.active)
        started, failed = self.clock(), False
        try:
            return action()
        except Exception:
            failed = True
            raise
        finally:
            elapsed = self.clock() - started
            with self.condition:
                self.active -= 1
                self.errors = self.errors + 1 if failed else 0
                slow = elapsed >= self.slow_seconds
                self.fast_successes = 0 if failed or slow else self.fast_successes + 1
                previous = self.limit
                if self.errors >= 3 or slow:
                    self.limit = max(1, self.limit // 2)
                    reason = "连续三次请求失败" if self.errors >= 3 else "单次响应达到五秒"
                    self.errors = 0
                elif self.fast_successes >= 8:
                    self.limit = min(self.maximum, self.limit + 1)
                    self.fast_successes = 0
                    reason = "连续八次请求正常，逐级恢复"
                else:
                    reason = ""
                if previous != self.limit:
                    self.changes.append({"before": previous, "after": self.limit, "reason": reason})
                    self.changes = self.changes[-128:]
                self.condition.notify_all()

    def summary(self):
        with self.condition:
            return {"configured": self.maximum, "effective": self.limit, "peak_active": self.peak,
                    "changes": list(self.changes), "slow_response_seconds": self.slow_seconds}


class LimitedManager:
    def __init__(self, manager, limiter, stop):
        self.manager, self.limiter, self.stop = manager, limiter, stop

    def __getattr__(self, name):
        value = getattr(self.manager, name)
        if not callable(value):
            return value
        return lambda *args, **kwargs: self.limiter.call(lambda: value(*args, **kwargs), stop=self.stop)


def bounded_map(items, worker, *, limit, stop=lambda: None):
    """Only keep up to limit tasks in flight; completed data survives stopping."""
    waiting = iter(items)
    completed = []
    executor = ThreadPoolExecutor(max_workers=max(1, limit))
    pending = {}
    def submit():
        if stop():
            return False
        try:
            item = next(waiting)
        except StopIteration:
            return False
        pending[executor.submit(worker, item)] = item
        return True
    try:
        for _ in range(max(1, limit)):
            if not submit():
                break
        while pending:
            done, _ = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
            for future in done:
                item = pending.pop(future)
                try:
                    completed.append((item, future.result(), None))
                except Exception as exc:
                    completed.append((item, None, exc))
                submit()
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    return completed, list(waiting)
