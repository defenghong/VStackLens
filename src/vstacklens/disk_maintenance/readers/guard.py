"""Exact read surface. Task metadata is checked before dispatch."""
from __future__ import annotations

from datetime import datetime, timedelta

from pyVmomi import vim

from ..model import MODES

TASK_HISTORY_ALIASES = {
    "CreateCollectorForTasks": "CreateCollector",
    "ReadNextTasks": "ReadNext",
    "ReadPreviousTasks": "ReadPrev",
    "DestroyCollector": "Remove",
}
TASK_HISTORY_METHODS = frozenset(TASK_HISTORY_ALIASES)
READ_PROPERTIES = frozenset({"HostSystem.recentTask"})
TASK_HISTORY_PADDING = timedelta(minutes=5)
TASK_HISTORY_PAGE_SIZE = 64

READ_METHODS = frozenset({
    "RetrieveContent", "GetConfigInfoEx", "GetWitnessHosts", "QueryDiskMappings",
    "QueryDisksForVsan", "QueryHostStatus", "RetrieveDiskPartitionInfo", "QueryBootDevices",
    "QueryClusterHealthSummary", "QuerySyncingVsanObjectsSummary", "QuerySpaceUsage",
    "QueryByRollupComplianceStatus", "GetResourceCheckStatus", "QueryObjectsOnPhysicalVsanDisk",
}) | TASK_HISTORY_METHODS


def _task_type(result):
    return (isinstance(result, type) and issubclass(result, vim.Task)) or (
        isinstance(getattr(result, "Item", None), type) and issubclass(result.Item, vim.Task))


def _guard_task_history(target, method, arguments):
    if method == "CreateCollectorForTasks":
        spec = arguments.get("filter")
        if not isinstance(target, vim.TaskManager) or set(arguments) != {"filter"} or not isinstance(spec, vim.TaskFilterSpec):
            raise PermissionError("只能在当前会话建立有范围的任务历史收集器")
        entity, window = spec.entity, spec.time
        if (entity is None or not isinstance(entity.entity, vim.HostSystem) or entity.recursion != "self"
                or window is None or window.timeType != "queuedTime"):
            raise PermissionError("任务历史只查指定主机自身的入队时间")
        begin, end = window.beginTime, window.endTime
        if (not all(isinstance(value, datetime) and value.utcoffset() is not None for value in (begin, end))
                or not timedelta(0) < end - begin <= 2 * TASK_HISTORY_PADDING):
            raise PermissionError("任务历史必须限定在十分钟入队时间窗内")
        return

    if not isinstance(target, vim.TaskHistoryCollector):
        raise PermissionError("只允许使用任务历史收集器")
    if method == "DestroyCollector":
        if arguments:
            raise PermissionError("释放任务历史收集器无需参数")
    elif (set(arguments) != {"maxCount"} or type(arguments["maxCount"]) is not int
            or not 0 < arguments["maxCount"] <= TASK_HISTORY_PAGE_SIZE):
        raise PermissionError("只允许有界读取任务历史页")


def read_host_recent_tasks(host):
    if not isinstance(host, vim.HostSystem):
        raise PermissionError("HostSystem.recentTask 只接受本次目标主机")
    tasks = host.recentTask
    if not isinstance(tasks, (list, tuple)) or any(not isinstance(task, vim.Task) for task in tasks):
        raise ValueError("HostSystem.recentTask 未返回可核对的 Task 列表")
    return tasks


def query(target, method: str, **arguments):
    if method not in READ_METHODS:
        raise PermissionError(f"只读名单拒绝 {method}")
    if method in TASK_HISTORY_METHODS:
        _guard_task_history(target, method, arguments)
    if method == "QueryClusterHealthSummary" and (
        arguments.get("fetchFromCache") is not True
        or not set(arguments) <= {"cluster", "fetchFromCache", "includeObjUuids"}
        or arguments.get("includeObjUuids") is not True or arguments.get("cluster") is None
    ):
        raise PermissionError("只允许读取选定集群的缓存健康")
    if method == "QuerySpaceUsage" and (set(arguments) != {"cluster", "whatifCapacityOnly"}
            or arguments["cluster"] is None or arguments["whatifCapacityOnly"] is not False):
        raise PermissionError("只允许读取选定集群的现状容量")
    if method == "GetResourceCheckStatus":
        spec = arguments.get("resourceCheckSpec")
        entities = getattr(spec, "entities", None)
        cluster_status = set(arguments) == {"cluster"} and arguments["cluster"] is not None
        scoped_estimate = (set(arguments) == {"cluster", "resourceCheckSpec"} and arguments["cluster"] is not None
                and getattr(spec, "operation", None) == "EnterMaintenanceMode" and entities
                and len(entities) == 1 and entities[0] and not getattr(spec, "parent", None)
                and getattr(getattr(getattr(spec, "maintenanceSpec", None), "vsanMode", None),
                           "objectAction", None) in MODES)
        if not (cluster_status or scoped_estimate):
            raise PermissionError("仅可读取指定主机与所选迁移方式已有的资源检查结果")
    if method == "QueryObjectsOnPhysicalVsanDisk":
        disks = arguments.get("disks")
        if set(arguments) != {"disks"} or not isinstance(disks, (list, tuple)) or len(disks) != 1 or not isinstance(disks[0], str) or not disks[0]:
            raise PermissionError("只能查询已核对的单一 vSAN 磁盘 UUID")
    if target is None:
        raise ValueError(f"接口未读到 {method}")
    alias = TASK_HISTORY_ALIASES.get(method, method)
    method_info = getattr(type(target), "_GetMethodInfo", None)
    if method_info:
        sdk_info = method_info(alias)
        if method in TASK_HISTORY_METHODS and sdk_info.wsdlName != method:
            raise PermissionError("任务历史方法的 SDK 绑定与只读名单不符")
        if _task_type(sdk_info.result):
            raise PermissionError("读取方法的 SDK 元数据返回 Task")
    value = getattr(target, alias)(**arguments)
    if isinstance(value, vim.Task) or isinstance(value, (tuple, list)) and any(isinstance(item, vim.Task) for item in value):
        raise PermissionError("读取结果为 Task，拒绝采用")
    return value
