"""Explicit remote method allowlist, in addition to the static safety test."""
from __future__ import annotations

READ_METHODS = frozenset({
    "RetrieveContent", "CurrentTime", "CreateContainerView", "Destroy",
    "QueryNetworkHint", "QueryDisksForVsan", "QueryHostStatus", "QueryDateTime", "RetrieveDiskPartitionInfo",
    "QueryAssignedLicenses", "GetConfigInfoEx",
    "QueryClusterHealthSummary", "QuerySyncingVsanObjectsSummary", "QuerySpaceUsage",
    "GetWitnessHosts", "QueryByRollupComplianceStatus", "FetchPorts",
    "QueryBootDevices", "FindByUuid",
})


def query(target, method: str, *args, **kwargs):
    if method not in READ_METHODS:
        raise PermissionError(f"第 1 批只读边界拒绝此方法：{method}")
    if method in {"VsanQueryVcClusterHealthSummary", "QueryClusterHealthSummary"} and kwargs.get("fetchFromCache") is not True:
        raise PermissionError("本批 vSAN 健康只允许 fetchFromCache=True")
    if target is None:
        raise RuntimeError(f"接口不可用：{method}")
    info_getter = getattr(type(target), "_GetMethodInfo", None)
    if method == "Destroy":
        if info_getter is None or info_getter(method).wsdlName != "DestroyView":
            raise PermissionError("只允许销毁本会话的查询 View")
    if info_getter:
        from pyVmomi import vim
        result = info_getter(method).result
        if isinstance(result, type) and issubclass(result, vim.Task):
            raise PermissionError("本批禁止返回 Task 的方法，包括无 _Task 后缀的方法")
    return getattr(target, method)(*args, **kwargs)
