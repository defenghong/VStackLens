"""Bounded, session-local task history and target-host task observations."""
from __future__ import annotations

from datetime import UTC, datetime

from pyVmomi import vim, vmodl
from vstacklens.vsan_expansion.readers.normalize import identifier

from .guard import TASK_HISTORY_PADDING, TASK_HISTORY_PAGE_SIZE, query, read_host_recent_tasks

TASK_STATES = frozenset({"queued", "running", "success", "error"})
HISTORY_PAGES = 8


class TaskHistoryUnavailable(RuntimeError):
    """The queried history could not be read to completion."""


def _queued_window(dispatched_at):
    if not isinstance(dispatched_at, str):
        raise ValueError("原调用缺少发出时间，无法限定任务历史")
    dispatch = datetime.fromisoformat(dispatched_at)
    if dispatch.utcoffset() is None:
        raise ValueError("原调用发出时间缺少时区，无法限定任务历史")
    dispatch = dispatch.astimezone(UTC)
    return vim.TaskFilterSpec.ByTime(timeType="queuedTime", beginTime=dispatch - TASK_HISTORY_PADDING,
                                     endTime=dispatch + TASK_HISTORY_PADDING)


def find_task_in_history(task_manager, host, key, dispatched_at):
    spec = vim.TaskFilterSpec(
        entity=vim.TaskFilterSpec.ByEntity(entity=host, recursion="self"),
        time=_queued_window(dispatched_at),
    )
    if task_manager is None:
        raise TaskHistoryUnavailable("任务管理器未读到")
    try:
        collector = query(task_manager, "CreateCollectorForTasks", filter=spec)
    except (vmodl.MethodFault, ConnectionError, TimeoutError) as exc:
        raise TaskHistoryUnavailable("无法建立任务历史收集器") from exc
    if not isinstance(collector, vim.TaskHistoryCollector):
        raise ValueError("vCenter 未返回可核实的任务历史收集器")

    try:
        # The new collector starts at its oldest item. Reading forward also
        # includes matching tasks on the latest page without repositioning it.
        for _ in range(HISTORY_PAGES):
            try:
                page = query(collector, "ReadNextTasks", maxCount=TASK_HISTORY_PAGE_SIZE)
            except (vmodl.MethodFault, ConnectionError, TimeoutError) as exc:
                raise TaskHistoryUnavailable("任务历史页读取失败") from exc
            if page is None:
                raise TaskHistoryUnavailable("任务历史页未返回列表")
            if not isinstance(page, (list, tuple)) or any(not isinstance(item, vim.TaskInfo) for item in page):
                raise ValueError("任务历史返回的列表无法核实")
            if not page:
                return None
            matches = [item for item in page if item.key == key]
            if len(matches) > 1:
                raise ValueError("任务历史存在重复的原 Task key")
            if matches:
                return matches[0]
        raise TaskHistoryUnavailable("任务历史在本次分页上限内未读完")
    finally:
        try:
            query(collector, "DestroyCollector")
        except Exception as exc:
            raise ValueError(f"任务历史收集器未能释放 · {type(exc).__name__}") from exc


def verify_no_recent_disk_tasks(host):
    tasks = read_host_recent_tasks(host)
    for task in tasks:
        key = identifier(task)
        info = task.info
        if not isinstance(info, vim.TaskInfo) or not key or info.key != key or info.state not in TASK_STATES:
            raise ValueError("目标主机近期 Task 的编号或状态无法核实")
        if info.state in {"queued", "running"}:
            operation = " ".join(value for value in (info.name, info.descriptionId) if value).strip().casefold()
            if not operation or operation in {"task", "unknown"}:
                raise PermissionError(f"目标主机有排队或运行的 Task {key}，操作类型未读到")
            if any(marker in operation for marker in ("disk", "storage", "vsan")):
                raise PermissionError(f"目标主机有排队或运行的移盘或存储相关 Task {key}")
    return len(tasks)
