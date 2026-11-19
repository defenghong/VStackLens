from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from vstacklens.deep.history_paging import read_history_pages
from vstacklens.deep.history_records import compact_task
from vstacklens.deep.pyvmomi_types import register_reference_types


def collect_tasks(manager: Any, *, days: int, limit: int, stop: Callable[[], str | None], progress=None):
    end = datetime.now(UTC)
    begin = end - timedelta(days=days)
    meta = {"skipped_count": 0, "skipped_error_types": {}, "degraded": False,
            "window_start": begin.isoformat().replace("+00:00", "Z"),
            "window_end": end.isoformat().replace("+00:00", "Z")}
    factory = getattr(manager, "CreateCollectorForTasks", None)
    rows = []
    if reason := stop():
        meta.update(degraded=True, reason=reason)
        return rows, meta
    try:
        if not factory:
            raise NotImplementedError("task_history_interface_unavailable")
        from pyVmomi import vim
        register_reference_types()

        def create(start: datetime, finish: datetime):
            spec = vim.TaskFilterSpec(time=vim.TaskFilterSpec.ByTime(
                timeType="startedTime", beginTime=start, endTime=finish,
            ))
            return factory(spec)

        meta.update(retention="task_history", source="TaskManager.CreateCollectorForTasks")
        read_history_pages(
            create, kind="Tasks", begin=begin, end=end, limit=limit, stop=stop, meta=meta, retained=rows,
            project=compact_task,
            identity=lambda task: task.key or (task.name, task.entityName, task.state, task.queueTime),
            order_page=lambda page: page,
            progress=progress,
        )
        return rows, meta
    except Exception as exc:
        if meta.get("opened_windows"):
            meta.update(degraded=True, reason=meta.get("reason") or type(exc).__name__)
            return rows, meta
        meta.update(retention="recentTask", source="TaskManager.recentTask", degraded=True,
                    retention_reason=type(exc).__name__)
        return list(getattr(manager, "recentTask", []) or []), meta
