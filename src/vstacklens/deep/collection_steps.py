from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from vstacklens.deep.collection_progress import ProgressSteps


T = TypeVar("T")


class CollectionSteps:
    """Isolate failed read steps while retaining completed records and diagnostics."""

    def __init__(
        self,
        collection_log: list[dict[str, Any]],
        describe_error: Callable[[Exception, str], dict[str, Any]],
        progress: ProgressSteps,
    ) -> None:
        self.collection_log = collection_log
        self.describe_error = describe_error
        self.progress = progress
        self.failures: set[str] = set()

    def run(self, action: str, producer: Callable[[], T], fallback: Callable[[], T], *, skip_reason=None) -> T:
        if skip_reason:
            self.progress.skipped(action)
            return fallback()
        with self.progress.stage(action):
            result = self._produce(action, producer, fallback)
            if self.failed(action):
                self.progress.update(action, outcome="failed", detail="读取未完成", emit=False)
            elif isinstance(result, list) and action not in {"task.history", "performance.daily"}:
                self.progress.update(action, completed=len(result), emit=False)
            return result

    def _produce(self, action: str, producer: Callable[[], T], fallback: Callable[[], T]) -> T:
        try:
            return producer()
        except Exception as exc:  # SDK decoding can fail before the read returns.
            details = self.describe_error(exc, action)
            self.failures.add(action)
            self.collection_log.append({
                "action": action,
                "status": "error",
                "error_category": details.get("category", "unknown"),
                "failure_details": details,
                "record_count": 0,
            })
            return fallback()

    def failed(self, action: str) -> bool:
        return action in self.failures
