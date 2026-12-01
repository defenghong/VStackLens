"""Approved names are log metadata, never attributes on an SDK object."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


WHITELIST = {
    "Folder.AddStandaloneHost_Task": ("Folder", (2,)),
    "HostSystem.EnterMaintenanceMode_Task": ("HostSystem", (3,)),
    "HostNetworkSystem.UpdateDnsConfig": ("HostNetworkSystem", (4,)),
    "HostDateTimeSystem.UpdateDateTimeConfig": ("HostDateTimeSystem", (5,)),
    "HostServiceSystem.UpdateServicePolicy": ("HostServiceSystem", (5,)),
    "HostServiceSystem.StartService": ("HostServiceSystem", (5,)),
    "LicenseAssignmentManager.UpdateAssignedLicense": ("LicenseAssignmentManager", (6,)),
    "HostNetworkSystem.AddVirtualSwitch": ("HostNetworkSystem", (7,)),
    "HostNetworkSystem.UpdateVirtualSwitch": ("HostNetworkSystem", (7,)),
    "HostNetworkSystem.AddPortGroup": ("HostNetworkSystem", (7,)),
    "HostNetworkSystem.UpdatePortGroup": ("HostNetworkSystem", (7,)),
    "DistributedVirtualSwitch.ReconfigureDvs_Task": ("DistributedVirtualSwitch", (7,)),
    "HostNetworkSystem.AddVirtualNic": ("HostNetworkSystem", (8,)),
    "HostVirtualNicManager.SelectVnicForNicType": ("HostVirtualNicManager", (8,)),
    "ClusterComputeResource.MoveInto_Task": ("ClusterComputeResource", (11,)),
    "VsanVcClusterConfigSystem.VsanClusterReconfig": ("VsanVcClusterConfigSystem", (11,)),
    "VsanVcDiskManagementSystem.InitializeDiskMappings": ("VsanVcDiskManagementSystem", (12,)),
    "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary": ("VsanVcClusterHealthSystem", (13,)),
    "HostSystem.ExitMaintenanceMode_Task": ("HostSystem", (14,)),
}

UNDO_WHITELIST = {
    "HostNetworkSystem.RemoveVirtualNic": ("HostNetworkSystem", (8,)),
    "HostNetworkSystem.RemovePortGroup": ("HostNetworkSystem", (7,)),
    "HostNetworkSystem.RemoveVirtualSwitch": ("HostNetworkSystem", (7,)),
    "HostNetworkSystem.UpdateVirtualSwitch": ("HostNetworkSystem", (7,)),
    "HostNetworkSystem.UpdatePortGroup": ("HostNetworkSystem", (7,)),
    "DistributedVirtualSwitch.ReconfigureDvs_Task": ("DistributedVirtualSwitch", (7,)),
    "LicenseAssignmentManager.UpdateAssignedLicense": ("LicenseAssignmentManager", (6,)),
    "HostDateTimeSystem.UpdateDateTimeConfig": ("HostDateTimeSystem", (5,)),
    "HostServiceSystem.UpdateServicePolicy": ("HostServiceSystem", (5,)),
    "HostServiceSystem.StopService": ("HostServiceSystem", (5,)),
    "HostNetworkSystem.UpdateDnsConfig": ("HostNetworkSystem", (4,)),
    "HostSystem.ExitMaintenanceMode_Task": ("HostSystem", (3,)),
    "ComputeResource.Destroy_Task": ("ComputeResource", (2,)),
}

TASK_TIMEOUTS = {"add_host": 300, "maintenance": 900, "dvs": 300, "move_host": 300, "disk_group": 1800, "other": 300, "readback": 30}


@dataclass
class Operation:
    step: int
    method: str
    target: dict
    parameters: dict
    substep: str = ""
    direction: str = "execute"


class MaintenanceExitNotReady(ValueError):
    def __init__(self):
        super().__init__("第 13 步尚未完成并单独确认，不能退出维护模式。未发出写调用。")


class OperationError(RuntimeError):
    def __init__(self, raw: str, explanation: str, task: str = "模拟任务"):
        super().__init__(raw)
        self.raw = raw
        self.explanation = explanation
        self.task = task
        self.differences = []


class WriteOperations(Protocol):
    def apply(self, operation: Operation) -> dict: ...
    def restore_simulation(self, snapshot, step: int, operator: str, after=None) -> dict: ...
    def undo_step(self, before, after, step: int, operator: str, created=None) -> dict: ...
