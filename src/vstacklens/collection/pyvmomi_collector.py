from __future__ import annotations

import base64
import http.client
import json
import math
import ssl
import socket
import tempfile
import re
import hashlib
import threading
import urllib.error
import urllib.parse
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic
from typing import Any, Callable, NamedTuple

from vstacklens.collection.collection_metrics import CollectionMetrics
from vstacklens.collection.collection_plan import CollectionPlan
from vstacklens.collection import maintenance_sdk, standard_network, tls_policy, vcenter_appliance, vsan_standard_health
from vstacklens.collection.dvs_checks import distributed_switch_checks
from vstacklens.core.context import RunContext
from vstacklens.inventory.system_vm import classify_system_vm, network_identity
from vstacklens.inventory.vm_roles import capture_vm_identity
from vstacklens.collection.license_state import query_entity_license, fields as license_fields, expiration_state


VSAN_DATASTORE_USED_WARNING_PERCENT = 80.0
VSAN_DATASTORE_USED_ATTENTION_PERCENT = 75.0
HOST_CPU_OVERCOMMIT_RATIO_WARNING = 4.0
HOST_MEMORY_OVERCOMMIT_RATIO_WARNING = 1.5
LOCAL_DATASTORE_TYPES = {"vmfs"}
VSAN_HEALTH_OK_VALUES = {"", "green", "healthy", "ok", "passed", "normal", "compliant"}
VSAN_HEALTH_UNKNOWN_VALUES = {"unknown", "notavailable", "not_available", "not collected", "not_collected", "skipped"}
VSAN_HEALTH_BAD_TOKENS = {
    "red",
    "yellow",
    "warning",
    "warn",
    "error",
    "failed",
    "fail",
    "unhealthy",
    "degraded",
    "noncompliant",
    "non-compliant",
    "inaccessible",
}
VSAN_DISK_BAD_STATES = {"red", "yellow", "error", "degraded", "failed", "unhealthy", "offline", "absent", "lost", "notmounted"}
PORTGROUP_SECURITY_COLLECTOR_SOURCE = (
    "host.config.network.portgroup[].computedPolicy.security, "
    "host.config.network.portgroup[].spec.policy.security, "
    "host.config.network.vswitch[].spec.policy.security, "
    "vim.dvs.DistributedVirtualPortgroup.config.defaultPortConfig.securityPolicy, "
    "vim.DistributedVirtualSwitch.config.defaultPortConfig.securityPolicy"
)
LOCAL_DATASTORE_COLLECTOR_SOURCE = (
    "vm.datastore[], datastore.summary.type, datastore.host[], vm.runtime.host"
)
HARDWARE_HEALTH_COLLECTOR_SOURCE = (
    "host.runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo[]"
)
POWER_POLICY_COLLECTOR_SOURCE = "host.config.powerSystemInfo.currentPolicy"
DATASTORE_CLUSTER_COLLECTOR_SOURCE = "datastore.host[].key.parent"
HOST_RESOURCE_COLLECTOR_SOURCE = (
    "host.hardware.cpuInfo.numCpuCores, host.hardware.cpuInfo.numCpuThreads, "
    "host.hardware.memorySize, host.vm[].runtime.powerState, host.vm[].config.template, "
    "host.vm[].config.hardware.numCPU, host.vm[].config.hardware.memoryMB"
)
HOST_RESOURCE_ALLOCATION_SCOPE = "只统计开机、非模板的虚拟机（含系统虚拟机）。"
GUEST_OS_COLLECTOR_SOURCE = (
    "vm.guest.guestFullName, vm.config.guestFullName, vm.config.guestId, "
    "vm.guest.toolsRunningStatus"
)
VSAN_COLLECTOR_SOURCE = (
    "datastore.summary.type, datastore.info, datastore.host[].key.parent, "
    "vsanapiutils.GetVsanVcMos, "
    "vim.cluster.VsanVcClusterConfigSystem.VsanClusterGetConfig/GetConfigInfoEx, "
    "vim.cluster.VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary/QueryClusterHealthSummary, "
    "vim.cluster.VsanVcDiskManagementSystem.QueryDiskMappings, "
    "vim.cluster.VsanObjectSystem.QuerySyncingVsanObjectsSummary"
)
_VSAN_SSL_CONTEXT_LOCK = threading.RLock()
_REST_POLICY_SOURCE = "vcenter_rest.GET /api/vcenter/vm/{vm}/storage/policy/compliance"
_REST_POLICY_WORKERS = 4
_NTP_SERVICE_PATH = "host.config.service.service[].running"
_HARDWARE_STATUS_PATH = "host.runtime.healthSystemRuntime.hardwareStatusInfo"
_DVS_CHECK_FIELDS = {"dvs_member_issue_count", "dvs_health_issue_count"}


class _AlarmRead(NamedTuple):
    rows: list[tuple[str, dict[str, Any]]] | None
    unread_count: int | None


class PyVmomiCollector:
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 443,
        ssl_verify: bool = False,
        timeout: float = 8.0,
        retry_attempts: int = 0,
        cancel_requested: Callable[[], bool] | None = None,
    ) -> None:
        self.host = host
        self._vcenter_guest_addresses = {address} if (address := network_identity(host)) else set()
        self.username = username
        self.password = password
        self.port = port
        self.ssl_verify = tls_policy.verify_peer_certificate()
        self.timeout = timeout
        self.retry_attempts = retry_attempts
        self._soap_recovery = None
        self.cancel_requested = cancel_requested or (lambda: False)
        self.identity_validator = None
        self._collection_warnings: list[dict[str, Any]] = []
        self._collection_diagnostics: list[dict[str, Any]] = []
        self._service_instance: Any | None = None
        self._rest_session_id: str | None = None
        self._rest_connection: http.client.HTTPSConnection | None = None
        self._rest_policy_circuit: tuple[str, str] | None = None
        self._rest_policy_skipped: set[str] = set()
        self._rest_policy_catalog_loaded = False
        self._rest_policy_cache: dict[str, dict[str, Any]] = {}
        self._rest_policy_names: dict[str, str] = {}
        self._rest_policy_status: dict[str, Any] = {
            "collection_status": "not_collected",
            "source": "vcenter_rest.GET /api/vcenter/vm/{vm}/storage/policy/compliance",
        }
        self._vsan_policy_by_object_uuid: dict[str, dict[str, Any]] = {}
        self._property_snapshot_audit: dict[str, Any] = {}
        self._metrics: CollectionMetrics | None = None
        self._precheck_metrics: CollectionMetrics | None = None
        self._permission_cache = None
        self._progress = None
        self._check_paths: set[str] = set()
        self._vcenter_clock = None
        self._restarts = {}
        self._portgroup_usage_index = None
        self._vm_power_states = {}
        self._vm_template_states = {}
        self._power_off_events: dict[str, datetime] = {}
        self._reset_host_certificate_probe()

    def collect_vsan_management_inventory(
        self,
        service_instance: Any,
        clusters: list[Any],
        vms: list[Any] | None = None,
    ) -> dict[str, Any]:
        """Collect the bounded, read-only vSAN management view for another pipeline.

        The Deep Inspection collector shares this implementation so its vSAN
        evidence has the same API semantics as the standard inventory path.
        """

        result = self._collect_vsan_inventory(
            service_instance,
            clusters,
            vms,
            include_storage_policy=False,
            include_object_inventory=False,
        )
        result["api_diagnostics"] = list(self._collection_diagnostics)
        if result.get("status") == "collected" and self._collection_diagnostics:
            result["status"] = "partial"
        return result

    def precheck(self) -> None:
        try:
            from pyVim.connect import Disconnect, SmartConnect
        except ImportError as exc:
            raise RuntimeError("pyVmomi is not installed. Install with: python -m pip install -e .") from exc

        ssl_context = tls_policy.create_ssl_context()
        metrics = self._precheck_metrics = CollectionMetrics()
        from pyVmomi.SoapAdapter import SoapStubAdapter
        from vstacklens.collection.property_snapshot import SnapshotCancelledError
        from vstacklens.collection.soap_read_recovery import SoapReadRecovery

        with metrics.phase("connection", 1):
            try:
                service_instance = self._connect_with_retry(metrics, SmartConnect, ssl_context)
            except SnapshotCancelledError:
                return
            stub = getattr(service_instance, "_stub", None)
            metrics.attach(stub)
            recovery = SoapReadRecovery(stub, self.retry_attempts, self.cancel_requested, metrics) if isinstance(stub, SoapStubAdapter) else None
            try:
                content = service_instance.RetrieveContent()
                if self.identity_validator:
                    self.identity_validator(str(getattr(getattr(content, "about", None), "instanceUuid", "") or ""))
            except SnapshotCancelledError:
                return
            finally:
                try:
                    self._rest_session_id = None
                    self._rest_policy_cache = {}
                    self._rest_policy_names = {}
                    self._service_instance = None
                    if recovery is not None:
                        recovery.detach()
                    Disconnect(service_instance)
                finally:
                    metrics.detach_all()

    def collect(
        self,
        context: RunContext,
        plan: CollectionPlan,
        progress: Callable[[str, int], None] | None = None,
    ) -> dict[str, Any]:
        self._collection_warnings = []
        self._collection_diagnostics = []
        self._close_rest_connection()
        self._rest_policy_circuit = None
        self._rest_policy_skipped.clear()
        self._rest_policy_catalog_loaded = False
        self._rest_session_id = None
        self._rest_policy_cache = {}
        self._rest_policy_names = {}
        self._rest_policy_status = {
            "collection_status": "not_collected",
            "source": "vcenter_rest.GET /api/vcenter/vm/{vm}/storage/policy/compliance",
        }
        self._vsan_policy_by_object_uuid = {}
        self._property_snapshot_audit = {}
        self._portgroup_usage_index = None
        self._vm_power_states = {}
        self._vm_template_states = {}
        self._power_off_events = {}
        self._check_paths = set().union(*plan.properties.values())
        self._vcenter_clock = None
        self._restarts = {}
        self._reset_host_certificate_probe()
        collection_date = datetime.now().date().isoformat()
        try:
            from pyVim.connect import Disconnect, SmartConnect
            from pyVmomi import vim
            from vstacklens.collection.property_snapshot import begin_scope, SnapshotCancelledError
            from vstacklens.deep.pyvmomi_types import register_reference_types
        except ImportError as exc:
            raise RuntimeError("pyVmomi is not installed. Install with: python -m pip install -e .") from exc

        register_reference_types()
        ssl_context = tls_policy.create_ssl_context()

        metrics = self._precheck_metrics or CollectionMetrics()
        self._precheck_metrics = None
        try:
            connected_instance = metrics.measure("connection", self._connect_with_retry, metrics, SmartConnect, ssl_context, object_count=1)
        except SnapshotCancelledError:
            return {"objects": [], "collection_status": "cancelled", "collection_warnings": [], "collection_metrics": metrics.data}
        self._metrics = metrics
        self._progress = progress
        self._permission_cache = None
        raw_stub = getattr(connected_instance, "_stub", None)
        metrics.attach(raw_stub)
        # One observation scope belongs to this authenticated connection and run.
        # VM runtime, guest and summary are sampled in the same inventory scope.
        # Alarm reads retain their own live observation.
        snapshot_events: list[dict[str, Any]] = []
        snapshot = None
        objects: list[dict[str, Any]] = []
        instance_uuid: str | None = None
        bestpractice = "bestpractice" in plan.plugin_sources
        bestpractice_notes: list[str] = []
        bp_complete = False

        def result(status: str) -> dict[str, Any]:
            return {
                "objects": objects, "collection_status": status, "collection_warnings": self._collection_warnings,
                "collection_diagnostics": self._collection_diagnostics, "collection_metrics": metrics.data,
                **({"collection_notes": bestpractice_notes, "inventory_complete": bp_complete} if bestpractice else {}),
            }

        try:
            from pyVmomi.SoapAdapter import SoapStubAdapter
            from vstacklens.collection.soap_read_recovery import CollectionSessionLost, SoapReadRecovery

            if isinstance(raw_stub, SoapStubAdapter):
                self._soap_recovery = SoapReadRecovery(
                    raw_stub, self.retry_attempts, self.cancel_requested, metrics,
                    lambda: self._renew_soap_session(raw_stub, ssl_context, instance_uuid),
                )
            if bestpractice:
                from vstacklens.collection.bestpractice_inventory import collect_bestpractice, snapshot_paths
                observed_paths = snapshot_paths(plan, vim)
            else:
                observed_paths = {
                    vim.ManagedEntity: ("name", "parent"),
                    vim.ClusterComputeResource: ("configurationEx", "host", "datastore", "configIssue"),
                    vim.HostSystem: ("config", "hardware", "summary", "runtime", "configIssue", "vm", "configManager"),
                    vim.Datastore: ("summary", "host", "info"),
                    vim.VirtualMachine: ("config", "datastore", "snapshot", "runtime", "guest", "summary"),
                    vim.DistributedVirtualSwitch: ("config", "uuid", "runtime"),
                    vim.dvs.DistributedVirtualPortgroup: ("config", "key"),
                }
            snapshot = begin_scope(
                raw_stub,
                cache_paths_by_type=observed_paths,
                cancelled=self.cancel_requested,
                warning=snapshot_events.append,
            )
            service_instance = snapshot.bind(connected_instance) if snapshot is not None else connected_instance
            self._service_instance = service_instance
            content = metrics.measure("connection", service_instance.RetrieveContent)
            about = self._safe_getattr(content, "about", context="vcenter.about")
            instance_uuid = str(self._safe_getattr(about, "instanceUuid", context="vcenter.instanceUuid") or "") or None
            if self.identity_validator:
                self.identity_validator(instance_uuid or "")
            if bestpractice:
                try:
                    status = collect_bestpractice(
                        self, context, plan, service_instance, content, snapshot, objects, progress, bestpractice_notes,
                    )
                except CollectionSessionLost:
                    if not objects:
                        raise
                    bestpractice_notes.append("vCenter 会话中断，已保留此前取得的配置。")
                    return result("degraded")
                bp_complete = True
                return result(status)
            self._emit_progress(progress, "collecting_environment", 20)
            self._emit_progress(progress, "collecting_clusters", 25)
            with metrics.phase("inventory"):
                clusters = self._collect_view(content, vim.ClusterComputeResource, lambda item: item)
                metrics.count("object_count", len(clusters))
            if snapshot is not None:
                metrics.measure("cluster", snapshot.prefetch, content.propertyCollector, clusters)
            self._emit_progress(progress, "collecting_hosts", 30)
            with metrics.phase("inventory"):
                hosts = self._collect_view(content, vim.HostSystem, lambda item: item)
                metrics.count("object_count", len(hosts))
            if snapshot is not None:
                metrics.measure("host", snapshot.prefetch, content.propertyCollector, hosts)
            host_license_map = metrics.measure("license", self._host_license_assignments, content, hosts, object_count=len(hosts))
            self._emit_progress(progress, "collecting_storage_network", 38)
            with metrics.phase("inventory"):
                datastores = self._collect_view(content, vim.Datastore, lambda item: item)
                metrics.count("object_count", len(datastores))
            if snapshot is not None:
                metrics.measure("storage", snapshot.prefetch, content.propertyCollector, datastores)
            dvs_details = {}
            with metrics.phase("portgroups"):
                distributed_portgroups = self._collect_distributed_portgroups(content, vim)
                metrics.count("object_count", len(distributed_portgroups))
                if snapshot is not None:
                    snapshot.prefetch(content.propertyCollector, distributed_portgroups)
                if _DVS_CHECK_FIELDS & self._check_paths:
                    switches = maintenance_sdk.optional_read(
                        self._collect_view, content, vim.DistributedVirtualSwitch, lambda item: item,
                    )
                    metrics.count("object_count", len(switches or ()))
                    if snapshot is not None and switches:
                        snapshot.prefetch(content.propertyCollector, switches)
                    dvs_details = maintenance_sdk.optional_read(distributed_switch_checks, switches, distributed_portgroups, vim) or {}
            try:
                distributed_portgroup_index = metrics.measure("portgroups", self._distributed_portgroup_index, distributed_portgroups)
            except Exception as exc:  # noqa: BLE001 - optional DVS labels must not stop inventory collection
                self._record_collection_warning("distributed_portgroup_labels", exc)
                distributed_portgroup_index = {}
            self._emit_progress(progress, "collecting_vms", 45)
            with metrics.phase("inventory"):
                vms = self._collect_view(content, vim.VirtualMachine, lambda item: item)
                metrics.count("object_count", len(vms))
            if snapshot is not None:
                metrics.measure("vm", snapshot.prefetch, content.propertyCollector, vms)
            self._emit_progress(progress, "collecting_storage_network", 49)
            metrics.measure(
                "portgroups", self._prepare_portgroup_usage_index, content, vim, hosts, vms, distributed_portgroups,
                lambda percent: self._emit_progress(progress, "collecting_storage_network", percent),
                report_count=lambda current, total: self._emit_count("collecting_storage_network", current, total, 50),
            )
            self._emit_progress(progress, "collecting_vms", 51)
            perf = metrics.measure("performance", _PerformanceSampler, content, plan, metrics=metrics)
            with metrics.phase("vm"):
                powered_off = set()
                active_vms = []
                for vm in vms:
                    key = self._network_object_id(vm)
                    if key not in self._vm_power_states:
                        runtime = self._safe_getattr(vm, "runtime", None)
                        self._vm_power_states[key] = self._safe_getattr(runtime, "powerState", None)
                    if key not in self._vm_template_states:
                        config = self._safe_getattr(vm, "config", None)
                        self._vm_template_states[key] = self._safe_getattr(config, "template", None)
                    if self._vm_power_states[key] == "poweredOff":
                        if (moid := getattr(vm, "_moId", None)) is not None:
                            powered_off.add(str(moid))
                    elif self._vm_template_states[key] is not True:
                        active_vms.append(vm)
            with metrics.phase("performance"):
                perf.preload(
                    clusters, hosts, active_vms, self.cancel_requested,
                    lambda: None,
                    report_count=lambda current, total: self._emit_count("collecting_performance", current, total, 52),
                )
            self._emit_progress(progress, "collecting_alarms_permissions", 52)
            self._emit_progress(progress, "collecting_permissions", 53)
            role_inheritance_issues = metrics.measure(
                "permissions", self._safe_call, self._role_permission_inheritance_issues, content, context="vcenter.role_permission_inheritance",
            )
            self._emit_count("collecting_vsan", 0, len(clusters), 53)
            with metrics.phase("vsan", len(clusters)):
                vsan_inventory = self._collect_vsan_inventory(service_instance, clusters, vms)
                self._vsan_policy_by_object_uuid = self._vsan_policy_index(vsan_inventory)
                vsan_host_ids = {
                    str(getattr(host, "_moId", ""))
                    for cluster in clusters
                    if self._cluster_has_vsan_datastore(cluster)
                    for host in (getattr(cluster, "host", []) or [])
                }
            self._emit_count("collecting_vsan", len(clusters), len(clusters), 53)
            try:
                distributed_portgroup_security = metrics.measure("portgroups", self._distributed_portgroup_security_by_host, distributed_portgroups)
            except Exception as exc:  # noqa: BLE001 - optional DVS enrichment must not abort the inspection
                self._record_collection_warning("distributed_portgroup_security", exc)
                distributed_portgroup_security = {}
            self._emit_progress(progress, "building_vcenter_summary", 54)
            diagnostic_start = len(self._collection_diagnostics)
            alarm_read = metrics.measure("alarms", self._read_active_alarm_rows, content)
            alarm_details_partial = len(self._collection_diagnostics) > diagnostic_start
            alarm_counts = Counter(entity_id for entity_id, _ in alarm_read.rows or [])
            certificate_total = len(hosts) + 1
            self._emit_count("collecting_certificates", 0, certificate_total, 54)
            objects.append(metrics.measure(
                "inventory", self._vcenter_object, content, alarm_read, role_inheritance_issues,
                alarm_details_partial=alarm_details_partial, object_count=1,
            ))
            objects[-1]["properties"]["lifecycle_collection_date"] = collection_date
            objects[-1]["properties"].update(dvs_details)
            self._emit_count("collecting_certificates", 1, certificate_total, 54)
            if getattr(about, "apiType", None) == "VirtualCenter":
                appliance = metrics.measure("appliance", self._collect_appliance_checks, getattr(about, "version", None))
                objects[-1]["properties"].update(appliance)
            self._emit_count("building_cluster_objects", 0, len(clusters), 55)
            for index, cluster in enumerate(clusters, start=1):
                self._check_soap_session()
                if self.cancel_requested():
                    return result("cancelled")
                try:
                    objects.append(metrics.measure("cluster", self._cluster_object, cluster, perf, object_count=1))
                except Exception as exc:  # noqa: BLE001 - one slow cluster must not abort the inspection.
                    self._record_collection_warning("cluster_object", exc)
                    objects.append(self._failed_inventory_object(cluster, "ClusterComputeResource"))
                self._emit_count("building_cluster_objects", index, len(clusters), 55)
            self._emit_count("building_host_objects", 0, len(hosts), 56)
            if hosts and "host_clock_offset_seconds" in self._check_paths:
                query = maintenance_sdk.field(service_instance, "CurrentTime")
                if callable(query):
                    self._vcenter_clock = metrics.measure("host", maintenance_sdk.sample_clock, query)
            if hosts and "host_unplanned_restart_count" in self._check_paths:
                self._restarts = metrics.measure(
                    "tasks_events", maintenance_sdk.recent_restart_evidence, content, hosts, vim, datetime.now(UTC),
                )
            nfs_mounts = standard_network.nfs_mounts_by_host(datastores) if "service_uplink_issue_count" in self._check_paths else {}
            portgroups = self._portgroup_usage_index[1] if self._portgroup_usage_index else {}
            vmkernel_consistency = metrics.measure(
                "host", standard_network.vmkernel_consistency, clusters, portgroups,
                self._effective_standard_nic_order, self._effective_distributed_uplink_order,
                self._physical_nic_switch_bindings,
            ) if "vmkernel_consistency_issue_count" in self._check_paths else {}
            for index, host in enumerate(hosts, start=1):
                self._check_soap_session()
                if self.cancel_requested():
                    return result("cancelled")
                try:
                    host_object = metrics.measure(
                        "host", self._host_object, host, perf, host_license_map.get(str(host._moId)),
                        distributed_portgroup_security, distributed_portgroup_index, distributed_portgroups,
                        nfs_mounts=nfs_mounts.get(str(host._moId), ()), object_count=1,
                    )
                    host_object["properties"].update(vmkernel_consistency.get(str(host._moId), {}))
                    host_object["properties"]["vsan_enabled"] = str(getattr(host, "_moId", "")) in vsan_host_ids
                    host_object["properties"]["lifecycle_collection_date"] = collection_date
                    objects.append(host_object)
                except Exception as exc:
                    failed_host = self._failed_inventory_object(host, "HostSystem")
                    self._record_collection_warning("host:" + failed_host["object_name"], exc)
                    failed_host["properties"]["connection_state"] = self._host_connection_state(host)
                    objects.append(failed_host)
                self._emit_count("collecting_certificates", index + 1, certificate_total, 56)
                self._emit_count("building_host_objects", index, len(hosts), 56)
            self._emit_count("building_storage_objects", 0, len(datastores), 57)
            for index, datastore in enumerate(datastores, start=1):
                self._check_soap_session()
                if self.cancel_requested():
                    return result("cancelled")
                try:
                    alarm_count = self._observed_alarm_count(alarm_counts[str(datastore._moId)], alarm_read.unread_count)
                    objects.append(metrics.measure(
                        "storage", self._datastore_object, datastore, perf, vsan_inventory, alarm_count=alarm_count, object_count=1,
                    ))
                except Exception as exc:  # noqa: BLE001 - preserve coverage and mark this object unknown.
                    self._record_collection_warning("datastore_object", exc)
                    objects.append(self._failed_inventory_object(datastore, "Datastore"))
                self._emit_count("building_storage_objects", index, len(datastores), 57)
            self._emit_progress(progress, "building_vm_objects", 58)
            self._emit_count("building_vm_objects", 0, len(vms), 58)
            self._power_off_events = metrics.measure(
                "tasks_events", self._read_power_off_events, content, powered_off,
                lambda: self._emit_progress(progress, "building_vm_objects", 58), object_count=len(powered_off),
            )
            self._vcenter_guest_addresses = metrics.measure("vm", self._read_vcenter_guest_addresses, content, about) if vms else set()
            vm_total = max(len(vms), 1)
            for index, vm in enumerate(vms, start=1):
                if self.cancel_requested():
                    return result("cancelled")
                # An object count remains meaningful even when the integer percent
                # has not changed. Emit after each completed object, too.
                self._emit_progress(progress, f"building_vm_objects:{index - 1}/{len(vms)}", 58 + min(1, int((index - 1) * 2 / vm_total)))
                try:
                    objects.append(metrics.measure("vm", self._vm_object, vm, vim, perf, content, object_count=1))
                except Exception as exc:  # noqa: BLE001 - preserve the rest of a large VM inventory.
                    self._record_collection_warning("vm_object", exc)
                    objects.append(self._failed_inventory_object(vm, "VirtualMachine"))
                self._emit_progress(progress, f"building_vm_objects:{index}/{len(vms)}", 58 + min(1, int(index * 2 / vm_total)))
            self._check_soap_session()
            return result("degraded" if self._collection_warnings else "collected")
        except SnapshotCancelledError:
            return result("cancelled")
        finally:
            try:
                if self._rest_policy_circuit is not None:
                    reason, error_type = self._rest_policy_circuit
                    self._collection_diagnostics.append({
                        "context": "storage_policy.circuit", "status": "short_circuited", "reason": reason,
                        "error_type": error_type, "skipped_vm_count": len(self._rest_policy_skipped),
                    })
                self._close_rest_connection()
                if self._host_certificate_stop is not None:
                    self._collection_diagnostics.append({
                        "context": "host_certificate_probe", "status": "short_circuited",
                        "reason": self._host_certificate_stop, "skipped_host_count": self._host_certificate_skipped,
                    })
                if snapshot is not None:
                    self._capture_property_snapshot_audit(snapshot, context, instance_uuid, snapshot_events, objects)
                    metrics.data["property_snapshot"] = snapshot.counters
            finally:
                try:
                    if snapshot is not None:
                        snapshot.close()
                finally:
                    self._rest_session_id = None
                    self._rest_policy_cache = {}
                    self._rest_policy_names = {}
                    self._service_instance = None
                    if self._soap_recovery is not None:
                        self._soap_recovery.detach()
                        self._soap_recovery = None
                    try:
                        metrics.measure("connection", Disconnect, connected_instance)
                    finally:
                        metrics.detach_all()
                        self._metrics = None
                        self._progress = None
                        self._permission_cache = None
                        self._check_paths.clear()
                        self._vcenter_clock = None
                        self._restarts = {}
                        self._portgroup_usage_index = None
                        self._vm_power_states.clear()
                        self._vm_template_states.clear()
                        self._power_off_events.clear()

    def _check_soap_session(self) -> None:
        if self._soap_recovery is not None:
            self._soap_recovery.check()

    def _measure_collection(self, stage, fn, *args, object_count=0, **kwargs):
        self._check_soap_session()
        if self._metrics is None:
            return fn(*args, **kwargs)
        return self._metrics.measure(stage, fn, *args, object_count=object_count, **kwargs)

    def _capture_property_snapshot_audit(self, snapshot, context, instance_uuid, events, objects) -> None:
        observations = snapshot.observations
        self._property_snapshot_audit = {
            "run_id": context.run_id,
            "vcenter_instance_uuid": instance_uuid,
            "counters": snapshot.counters,
            "observations": observations,
            "events": events,
        }
        by_identity: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for observation in observations:
            identity = (observation["sdk_type"].rsplit(".", 1)[-1], observation["moid"])
            by_identity.setdefault(identity, []).append(observation)
        for item in objects:
            observed = by_identity.get((item["object_type"], item["object_key"]))
            if observed:
                item.setdefault("properties", {})["sdk_property_observations"] = {
                    "run_id": context.run_id,
                    "vcenter_instance_uuid": instance_uuid,
                    "fields": observed,
                }

    def _emit_progress(self, progress: Callable[[str, int], None] | None, stage: str, percent: int) -> None:
        self._check_soap_session()
        if progress:
            progress(stage, percent)

    def _emit_count(self, stage: str, current: int, total: int, percent: int) -> None:
        self._emit_progress(self._progress, f"{stage}:{current}/{total}", percent)

    def _failed_inventory_object(self, obj: Any, object_type: str) -> dict[str, Any]:
        object_key = str(self._safe_getattr(obj, "_moId", "unknown", f"{object_type}.moid") or "unknown")
        object_name = str(self._safe_getattr(obj, "name", object_key, f"{object_type}[{object_key}].name") or object_key)
        return {
            "object_type": object_type,
            "object_key": object_key,
            "object_name": object_name,
            "object_path": object_name,
            "properties": {"collection_status": "failed", "data_quality": "unavailable"},
        }

    def _safe_getattr(self, obj: Any, attr: str, default: Any = None, context: str | None = None) -> Any:
        try:
            return getattr(obj, attr, default)
        except Exception as exc:  # noqa: BLE001 - pyVmomi properties can trigger remote reads/faults.
            self._record_collection_warning(context or attr, exc)
            return default

    def _safe_call(self, fn: Callable[..., Any], *args: Any, default: Any = None, context: str | None = None, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - optional SDK calls must not abort the inspection.
            self._record_collection_warning(context or getattr(fn, "__name__", "pyvmomi_call"), exc)
            return default

    def _safe_sequence(self, value: Any, context: str | None = None) -> list[Any] | None:
        if value is None:
            return None
        try:
            return list(value)
        except Exception as exc:  # noqa: BLE001 - remote arrays can fault while being expanded.
            self._record_collection_warning(context or "pyvmomi_sequence", exc)
            return None

    def _record_collection_warning(self, context: str, exc: Exception) -> None:
        from vstacklens.collection.diagnostics import exception_details
        details = exception_details(exc, secrets=(self.password, self._rest_session_id or ""), context=context)
        self._collection_diagnostics.append(details)
        warning = {
            "context": self._safe_warning_context(context),
            "status": self._exception_status(exc),
            "error_type": type(exc).__name__,
            "degraded": True,
        }
        if warning not in self._collection_warnings and len(self._collection_warnings) < 200:
            self._collection_warnings.append(warning)

    def _safe_warning_context(self, value: str) -> str:
        text = str(value or "pyvmomi").replace("\\", "/")
        text = re.sub(r"(?i)(password|passwd|pwd|token|session|cookie|secret|key)=[^,;\s]+", r"\1=***", text)
        return text[:160]

    def _smart_connect(self, smart_connect: Any, ssl_context: ssl.SSLContext | None) -> Any:
        return smart_connect(
            host=self.host, user=self.username, pwd=self.password,
            port=self.port, sslContext=ssl_context,
            httpConnectionTimeout=self.timeout,
        )

    def _connect_with_retry(self, metrics, smart_connect, ssl_context):
        from vstacklens.collection.property_snapshot import SnapshotCancelledError
        from vstacklens.collection.soap_read_recovery import transient_error, wait_for_retry

        attempt = 0
        while True:
            if self.cancel_requested():
                raise SnapshotCancelledError("连接读取已取消")
            try:
                return self._smart_connect(smart_connect, ssl_context)
            except Exception as exc:
                if not transient_error(exc) or attempt >= self.retry_attempts:
                    raise
                attempt += 1
                wait_for_retry(attempt, self.cancel_requested)
                metrics.count("object_count")
                metrics.data["soap_retries"] += 1

    def _renew_soap_session(self, raw_stub, ssl_context, expected_uuid) -> None:
        from pyVim.connect import Connect, Disconnect, GetSi, SetSi

        def renew():
            previous = GetSi()
            replacement = Connect(
                host=self.host, user=self.username, pwd=self.password, port=self.port,
                version=raw_stub.version, sslContext=ssl_context, httpConnectionTimeout=self.timeout,
            )
            usable = False
            try:
                renewed = replacement._stub
                if self._metrics is not None:
                    self._metrics.attach(renewed)
                content = replacement.RetrieveContent()
                about = getattr(content, "about", None)
                uuid = str(getattr(about, "instanceUuid", "") or "")
                if not expected_uuid or uuid != expected_uuid or renewed.version != raw_stub.version or not renewed.cookie:
                    raise RuntimeError("重新登录后的 vCenter 身份或会话无法验证")
                if self.identity_validator:
                    self.identity_validator(uuid)
                raw_stub.DropConnections()
                raw_stub.SetSessionId(renewed.GetSessionId())
                raw_stub.cookie = renewed.cookie
                usable = True
            finally:
                try:
                    if usable:
                        renewed.DropConnections()
                    else:
                        Disconnect(replacement)
                finally:
                    if GetSi() is None or GetSi() is replacement:
                        SetSi(previous)

        self._measure_collection("connection", renew, object_count=1)

    def _collect_view(self, content: Any, vim_type: Any, mapper: Any) -> list[dict[str, Any]]:
        from pyVmomi import vim

        recovery = self._soap_recovery
        while True:
            view = content.viewManager.CreateContainerView(content.rootFolder, [vim_type], True)
            generation = recovery.generation if recovery is not None else 0
            try:
                return [mapper(obj) for obj in view.view]
            except vim.fault.NotAuthenticated:
                if recovery is None or recovery.generation == generation:
                    raise
            finally:
                if recovery is None or recovery.generation == generation:
                    try:
                        view.Destroy()
                    except vim.fault.NotAuthenticated:
                        if recovery is None:
                            raise

    def _collect_distributed_portgroups(self, content: Any, vim: Any) -> list[Any]:
        dvs_namespace = getattr(vim, "dvs", None)
        portgroup_type = getattr(vim, "DistributedVirtualPortgroup", None) or getattr(
            dvs_namespace,
            "DistributedVirtualPortgroup",
            None,
        )
        if portgroup_type is None:
            return []
        try:
            return self._collect_view(content, portgroup_type, lambda item: item)
        except Exception as exc:
            self._record_collection_warning("distributed_portgroups", exc)
            return []

    def _distributed_portgroup_index(self, portgroups: list[Any]) -> dict[tuple[str, str], dict[str, str]]:
        index: dict[tuple[str, str], dict[str, str]] = {}
        for portgroup in portgroups:
            config = self._safe_getattr(portgroup, "config")
            dvs = self._safe_getattr(config, "distributedVirtualSwitch") if config else None
            switch_uuid = str(self._safe_getattr(dvs, "uuid", "") or "").strip()
            portgroup_key = str(self._safe_getattr(portgroup, "key", "") or "").strip()
            if not switch_uuid or not portgroup_key:
                continue
            index[(switch_uuid, portgroup_key)] = {
                "network_label": str(
                    self._safe_getattr(config, "name", None)
                    or self._safe_getattr(portgroup, "name", None)
                    or portgroup_key
                ).strip(),
                "switch": str(self._safe_getattr(dvs, "name", "") or "").strip(),
            }
        return index

    def _entity_name(self, entity: Any) -> str:
        value = self._safe_getattr(entity, "name") or self._safe_getattr(entity, "_moId")
        return str(value).strip() if value is not None else ""

    def _parent_names(self, entity: Any) -> list[str]:
        names: list[str] = []
        current = getattr(entity, "parent", None)
        seen: set[int] = set()
        generic_folders = {"Datacenters", "host", "vm", "datastore", "network"}
        while current is not None and id(current) not in seen and len(names) < 16:
            seen.add(id(current))
            name = self._entity_name(current)
            if name and name not in generic_folders and name != self.host:
                names.append(name)
            current = self._safe_getattr(current, "parent", context="entity.parent")
        return list(reversed(names))

    def _join_location(self, parts: list[str]) -> str:
        cleaned: list[str] = []
        for part in parts:
            text = str(part or "").strip()
            if text and (not cleaned or cleaned[-1] != text):
                cleaned.append(text)
        return " / ".join(cleaned)

    def _inventory_path(self, entity: Any) -> str:
        return self._join_location([self.host, *self._parent_names(entity), self._entity_name(entity)])

    def _asset_location(self, entity: Any, fallback: str | None = None) -> str:
        return self._join_location([self.host, *self._parent_names(entity)]) or fallback or self.host

    def _host_location(self, host: Any) -> str:
        return self._asset_location(host, self.host)

    def _vm_location(self, vm: Any) -> str:
        runtime_host = getattr(getattr(vm, "runtime", None), "host", None)
        if runtime_host is not None:
            host_name = self._entity_name(runtime_host)
            cluster = getattr(runtime_host, "parent", None)
            if cluster is not None:
                return self._join_location(
                    [
                        self.host,
                        *self._parent_names(cluster),
                        self._entity_name(cluster),
                        f"主机 {host_name}" if host_name else "",
                    ]
                )
            if host_name:
                return self._join_location([self.host, f"主机 {host_name}"])
        return self._asset_location(vm, self.host)

    def _datastore_location(self, datastore: Any) -> str:
        base = self._asset_location(datastore, self.host)
        mounts = self._safe_sequence(self._safe_getattr(datastore, "host", [], context="datastore.host"), context="datastore.host") or []
        host_names: list[str] = []
        cluster_names: list[str] = []
        for mount in mounts:
            host = self._safe_getattr(mount, "key", context="datastore.host[].key")
            host_name = self._entity_name(host)
            if host_name and host_name not in host_names:
                host_names.append(host_name)
            cluster_name = self._entity_name(self._safe_getattr(host, "parent", context="datastore.host[].key.parent"))
            if cluster_name and cluster_name not in cluster_names:
                cluster_names.append(cluster_name)
        if cluster_names:
            return self._join_location([base, f"挂载集群 {self._summarize_names(cluster_names)}"])
        if host_names:
            return self._join_location([base, f"挂载主机 {self._summarize_names(host_names)}"])
        return base

    def _summarize_names(self, names: list[str], limit: int = 5) -> str:
        shown = names[:limit]
        suffix = f" 等 {len(names)} 项" if len(names) > limit else ""
        return "、".join(shown) + suffix

    def _vcenter_object(
        self,
        content: Any,
        alarm_read: _AlarmRead,
        role_inheritance_issues: list[dict[str, str]] | None = None,
        *,
        alarm_details_partial: bool = False,
    ) -> dict[str, Any]:
        about = self._safe_getattr(content, "about", context="vcenter.about")
        admin_principals = self._measure_collection(
            "permissions", self._safe_call, self._vcenter_admin_principals, content, context="vcenter.admin_principals",
        )
        task_backlog, task_backlog_unread_count = self._measure_collection(
            "tasks_events", self._safe_call, self._task_backlog, content, default=(None, None), context="vcenter.recent_tasks",
        )
        active_red_alarms = active_yellow_alarms = None
        if alarm_read.rows is not None:
            active_red_alarms = [detail for _, detail in alarm_read.rows if detail["status"] == "红色"]
            active_yellow_alarms = [detail for _, detail in alarm_read.rows if detail["status"] == "黄色"]
        alarm_status = "unavailable" if alarm_read.rows is None else (
            "partial" if alarm_read.unread_count or alarm_details_partial else "collected"
        )
        self._vcenter_certificate_info = {}
        certificate_days = self._measure_collection(
            "certificates", self._safe_call, self._certificate_days_remaining, context="vcenter.certificate", object_count=1,
        )
        certificate = self._vcenter_certificate_info or {}
        license_info = self._measure_collection(
            "license", self._safe_call, self._vcenter_license_fields, content, default={}, context="vcenter.license", object_count=1,
        )
        return {
            "object_type": "vCenter",
            "object_key": self._safe_getattr(about, "instanceUuid", context="vcenter.instanceUuid") or self.host,
            "object_name": self.host,
            "object_path": self.host,
            "properties": {
                "asset_location": "vCenter 根对象",
                "connected": True,
                "version": self._safe_getattr(about, "version", context="vcenter.version"),
                "build": self._safe_getattr(about, "build", context="vcenter.build"),
                "build_current": None,
                "red_alarm_count": self._observed_alarm_count(len(active_red_alarms or []), alarm_read.unread_count),
                "active_red_alarms": active_red_alarms,
                "yellow_alarm_count": self._observed_alarm_count(len(active_yellow_alarms or []), alarm_read.unread_count),
                "active_yellow_alarms": active_yellow_alarms,
                "alarm_unread_count": alarm_read.unread_count,
                "alarm_detail_collection_status": alarm_status,
                "collection_warnings": self._collection_warnings,
                "certificate_days_remaining": certificate_days,
                "certificate_not_after": certificate.get('not_after'),
                "certificate_subject": certificate.get('subject'),
                "certificate_issuer": certificate.get('issuer'),
                "certificate_not_before": certificate.get('not_before'),
                "certificate_san": certificate.get('san'),
                **license_info,
                "vcenter_admin_account_count": None if admin_principals is None else len(admin_principals),
                "vcenter_admin_principals": admin_principals,
                "task_backlog_count": None if task_backlog is None else len(task_backlog),
                "task_backlog_items": task_backlog,
                "task_backlog_unread_count": task_backlog_unread_count,
                "role_permission_inheritance_issue_count": None
                if role_inheritance_issues is None
                else len(role_inheritance_issues),
                "role_permission_inheritance_issues": role_inheritance_issues,
            },
        }

    def _cluster_object(self, cluster: Any, perf: "_PerformanceSampler | None" = None) -> dict[str, Any]:
        cluster_key = str(self._safe_getattr(cluster, "_moId", "unknown", "cluster.moid"))
        cluster_name = str(self._safe_getattr(cluster, "name", cluster_key, f"cluster[{cluster_key}].name"))
        config = self._safe_getattr(cluster, "configurationEx", None, f"cluster[{cluster_name}].configurationEx")
        das = getattr(config, "dasConfig", None) if config else None
        drs = getattr(config, "drsConfig", None) if config else None
        host_context = f"cluster[{cluster_name}].host"
        hosts = self._safe_sequence(self._safe_getattr(cluster, "host", context=host_context), host_context)
        host_count = None if hosts is None else len(hosts)
        vmotion_enabled_host_count = self._cluster_vmotion_enabled_host_count(hosts or [])
        missing_vmotion_hosts = self._missing_vmotion_hosts(hosts or [])
        cluster_vmotion_missing_host_count = (
            None
            if vmotion_enabled_host_count is None or host_count == 0
            else max(0, host_count - vmotion_enabled_host_count)
        )
        cluster_summary = self._safe_getattr(cluster, "summary", context=f"cluster[{cluster_name}].summary")
        evc_mode = self._cluster_evc_mode(cluster_summary, config)
        versions = []
        evc_mismatches = []
        for host in hosts or []:
            host_name = self._entity_name(host)
            product = maintenance_sdk.field(maintenance_sdk.field(host, "config"), "product")
            version = maintenance_sdk.field(product, "version")
            build = maintenance_sdk.field(product, "build")
            if version or build:
                versions.append({"host": host_name, "version": version, "build": build})
            if evc_mode and self._host_connection_state(host) == "connected":
                effective = maintenance_sdk.field(maintenance_sdk.field(host, "summary"), "currentEVCModeKey")
                if effective and effective != evc_mode:
                    evc_mismatches.append({"host": host_name, "mode": effective})
        distinct = max((len({row[field] for row in versions if row[field]}) for field in ("version", "build")), default=0)
        version_count = distinct if distinct > 1 or (host_count and len(versions) == host_count) else None
        host_cpu_models = self._host_cpu_models(hosts)
        host_memory_capacity_gb_values = self._host_memory_capacity_gb_values(hosts)
        maintenance_hosts = self._maintenance_hosts(hosts)
        disabled_drs_rules = self._drs_disabled_rules(config)
        checks = {}
        if self._check_paths & {"ha_heartbeat_observed_count", "ha_vmcp_issue_count"}:
            shared_types = maintenance_sdk.shared_datastore_types(maintenance_sdk.field(cluster, "datastore"))
            checks.update(maintenance_sdk.ha_storage_checks(
                cluster, das, shared_types, read_heartbeat="ha_heartbeat_observed_count" in self._check_paths,
            ))
        if "drs_placement_issue_count" in self._check_paths and getattr(drs, "enabled", None) is True:
            from pyVmomi import vim

            drs_issues = maintenance_sdk.drs_placement(config, vim)
            checks.update(drs_placement_issue_count=None if drs_issues is None else len(drs_issues), drs_placement_issues=drs_issues)
        return {
            "object_type": "ClusterComputeResource",
            "object_key": cluster_key,
            "object_name": cluster_name,
            "object_path": self._inventory_path(cluster),
            "properties": {
                "asset_location": self._asset_location(cluster, self.host),
                "ha_enabled": getattr(das, "enabled", None),
                "admission_control_enabled": getattr(das, "admissionControlEnabled", None),
                "drs_enabled": getattr(drs, "enabled", None),
                "drs_behavior": getattr(drs, "defaultVmBehavior", None),
                "host_version_distinct_count": version_count,
                "host_version_builds": versions,
                "cluster_cpu_usage_avg": perf.metric(cluster, "cluster_cpu_usage_avg") if perf else None,
                "evc_enabled": True if evc_mode else (False if cluster_summary is not None else None),
                "evc_mode": evc_mode,
                "evc_host_mode_mismatch": bool(evc_mismatches),
                "evc_host_mode_mismatches": evc_mismatches,
                "host_cpu_models": host_cpu_models,
                "host_cpu_model_distinct_count": None if host_cpu_models is None else len(host_cpu_models),
                "host_memory_capacity_gb_values": host_memory_capacity_gb_values,
                "host_memory_capacity_skew_ratio": self._skew_ratio(host_memory_capacity_gb_values),
                "drs_disabled_rule_count": None if disabled_drs_rules is None else len(disabled_drs_rules),
                "drs_disabled_rules": disabled_drs_rules,
                "ha_heartbeat_datastore_count": self._ha_heartbeat_datastore_count(das),
                "heartbeat_datastore_names": self._ha_heartbeat_datastore_names(das),
                "ha_isolation_response": self._ha_isolation_response(das),
                "maintenance_host_count": None if maintenance_hosts is None else len(maintenance_hosts),
                "maintenance_hosts": maintenance_hosts,
                "host_count": host_count,
                "cluster_config_issues": self._configuration_issues(cluster),
                "_desktop_enrichment_fields": ["cluster_config_issues"],
                "vmotion_enabled_host_count": vmotion_enabled_host_count,
                "cluster_vmotion_missing_host_count": cluster_vmotion_missing_host_count,
                "missing_vmotion_hosts": missing_vmotion_hosts,
                **checks,
            },
        }

    @staticmethod
    def _configuration_issues(entity):
        """Keep native hints separate from rule results and customer findings."""
        try:
            issues = getattr(entity, "configIssue", None)
        except Exception:
            return None
        if issues is None:
            return None
        rows = []
        for issue in issues:
            try:
                kind = getattr(issue, "eventTypeId", None) or type(issue).__name__
                message = getattr(issue, "fullFormattedMessage", None) or getattr(issue, "message", None)
                rows.append({"type": str(kind), "message": str(message) if message else None})
            except Exception:
                continue
        return rows

    @staticmethod
    def _host_identity_fields(host):
        """Same SDK identity sources as pci_collector; no secondary remote probe."""
        from datetime import datetime, timezone
        def get(obj, *names):
            try:
                for name in names:
                    obj = getattr(obj, name, None)
                return obj if obj != "" else None
            except Exception:
                return None
        hardware = get(host, "hardware")
        system_info = get(hardware, "systemInfo")
        summary = get(host, "summary")
        summary_hardware = get(summary, "hardware")
        runtime = get(host, "runtime")
        product = get(host, "config", "product")
        serial = get(system_info, "serialNumber")
        if not serial:
            for item in get(system_info, "otherIdentifyingInfo") or []:
                if str(get(item, "identifierType", "key") or "").lower() in {"servicetag", "serialnumbertag"}:
                    serial = get(item, "identifierValue")
                    if serial:
                        break
        boot = get(runtime, "bootTime")
        if isinstance(boot, datetime):
            boot = (boot if boot.tzinfo else boot.replace(tzinfo=timezone.utc)).isoformat()
        elif boot is not None:
            try:
                parsed = datetime.fromisoformat(str(boot).replace("Z", "+00:00"))
                boot = (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).isoformat()
            except (TypeError, ValueError):
                boot = None
        parent = get(host, "parent")
        is_cluster = parent is not None and type(parent).__name__.endswith("ClusterComputeResource")
        return {
            "esxi_version": get(product, "version"),
            "esxi_build": get(product, "build"),
            "esxi_full_name": get(product, "fullName"),
            "host_vendor": get(summary_hardware, "vendor"),
            "host_model": get(summary_hardware, "model"),
            "host_serial_number": serial,
            "host_bios_version": get(hardware, "biosInfo", "biosVersion"),
            "host_cpu_model": get(summary_hardware, "cpuModel"),
            **{"host_cpu_" + name: get(summary_hardware, attr)
               for name, attr in (("packages", "numCpuPkgs"), ("cores", "numCpuCores"),
                                  ("threads", "numCpuThreads"), ("mhz", "cpuMhz"))},
            "host_memory_bytes": get(summary_hardware, "memorySize"),
            "host_boot_time": boot,
            "host_uptime_seconds": get(summary, "quickStats", "uptime"),
            "host_in_maintenance_mode": get(runtime, "inMaintenanceMode"),
            "host_cluster_name": get(parent, "name") if is_cluster else None,
        }

    def _host_connection_state(self, host: Any) -> str | None:
        runtime = self._safe_getattr(host, "runtime", context="host.runtime")
        state = self._safe_getattr(runtime, "connectionState", context="host.connectionState")
        return str(state) if state else None

    def _host_object(
        self,
        host: Any,
        perf: "_PerformanceSampler | None" = None,
        license_info: dict[str, Any] | None = None,
        distributed_portgroup_security_issues: dict[str, list[dict[str, Any]]] | None = None,
        distributed_portgroup_index: dict[tuple[str, str], dict[str, str]] | None = None,
        distributed_portgroups: list[Any] | None = None,
        *,
        nfs_mounts=(),
    ) -> dict[str, Any]:
        config = self._safe_getattr(host, "config", context="host.config")
        services = getattr(config, "service", None)
        ssh_running = self._service_running(services, "TSM-SSH")
        esxi_shell_running = self._service_running(services, "TSM")
        ntp_info = getattr(config, "dateTimeInfo", None)
        ntp_config = getattr(ntp_info, "ntpConfig", None)
        ntp_servers = getattr(ntp_config, "server", None)
        network = getattr(config, "network", None)
        switch_bindings = self._physical_nic_switch_bindings(network)
        physical_nic_details = self._physical_nic_details(host, distributed_portgroups, switch_bindings=switch_bindings)
        pnic_down_count, pnic_degraded_count = self._physical_nic_issue_counts_from_details(physical_nic_details)
        uplink_down = standard_network.uplink_link_health(physical_nic_details, switch_bindings)
        physical_nic_link_issue_count = self._sum_optional_counts(pnic_down_count, pnic_degraded_count)
        nic_detail = self._physical_nic_issue_detail_from_details(physical_nic_details)
        if physical_nic_link_issue_count is None and nic_detail:
            physical_nic_link_issue_count = len(nic_detail)
        storage_path_detail = self._storage_path_dead_detail(host)
        vmkernel_adapters = self._vmkernel_adapters(host, distributed_portgroup_index)
        vsan_vmk_adapters = self._vsan_vmk_adapters(host, distributed_portgroup_index)
        certificate_info = self._measure_collection("certificates", self._host_certificate_info, host, object_count=1)
        options = self._host_advanced_options(host)
        syslog_targets = self._syslog_targets(options)
        log_core_dump = self._host_log_core_dump_config(host, options, syslog_targets)
        license_info = license_info or self._host_license_from_config(host)
        portgroup_security_issues = self._portgroup_security_issues(host, distributed_portgroup_security_issues)
        connection_state = self._host_connection_state(host)
        hardware_source = HARDWARE_HEALTH_COLLECTOR_SOURCE
        checks = self._host_maintenance_checks(host, config) if connection_state == "connected" else {}
        if connection_state == "connected" and "service_uplink_issue_count" in self._check_paths:
            checks.update(standard_network.service_uplink_checks(host, config, nfs_mounts, switch_bindings))
        if _HARDWARE_STATUS_PATH in self._check_paths:
            health = maintenance_sdk.field(maintenance_sdk.field(host, "runtime"), "healthSystemRuntime") if connection_state == "connected" else None
            observation = maintenance_sdk.hardware_health(health, self._sensor_health_status)
            hardware_health_issues = observation.issues
            checks.update(
                host_hardware_unread_components=observation.unread_components,
                host_hardware_storage_unreported=observation.storage_unreported,
            )
            hardware_source += ", " + _HARDWARE_STATUS_PATH
        else:
            hardware_health_issues = self._host_hardware_health_issues(host)
        power_policy = self._host_power_policy(host)
        resource_allocation = self._host_resource_allocation(host)
        identity_fields = self._host_identity_fields(host)
        return {
            "object_type": "HostSystem",
            "object_key": str(host._moId),
            "object_name": host.name,
            "object_path": self._inventory_path(host),
            "properties": {
                "asset_location": self._host_location(host),
                **identity_fields,
                "_desktop_enrichment_fields": [*identity_fields, "host_config_issues"],
                "host_config_issues": self._configuration_issues(host),
                "connection_state": connection_state,
                "ssh_running": ssh_running,
                "ntp_server_count": None if ntp_servers is None else len(ntp_servers),
                "lockdown_mode": self._normalize_lockdown_mode(getattr(config, "lockdownMode", None)),
                "cpu_usage_avg": perf.metric(host, "cpu_usage_avg") if perf else None,
                "memory_usage_avg": perf.metric(host, "memory_usage_avg") if perf else None,
                "esxi_shell_running": esxi_shell_running,
                "syslog_configured": None if syslog_targets is None else bool(syslog_targets),
                "syslog_targets": syslog_targets,
                "firewall_default_incoming_blocked": self._firewall_default_incoming_blocked(host),
                "host_log_core_dump_configured": log_core_dump.get("configured"),
                "host_log_core_dump_detail": log_core_dump.get("detail"),
                "pnic_down_count": pnic_down_count,
                "pnic_degraded_count": pnic_degraded_count,
                "pnic_error_count": perf.metric(host, "pnic_error_count") if perf else None,
                "pnic_error_detail": perf.metric_detail(host, "pnic_error_count") if perf else [],
                "physical_nic_link_issue_count": physical_nic_link_issue_count,
                "physical_nic_uplink_down": uplink_down,
                "physical_nic_link_p2": any(row["redundancy_lost"] for row in uplink_down)
                or any(row["status"] == "degraded" for row in nic_detail),
                "storage_path_dead_count": None if storage_path_detail is None else len(storage_path_detail),
                "host_storage_paths_all_down": any(row["all_paths_down"] for row in storage_path_detail or ()),
                "affected_nics": [item["device"] for item in nic_detail],
                "link_speed_detail": nic_detail,
                "physical_nic_details": physical_nic_details,
                "affected_storage_paths": storage_path_detail,
                "uplink_down_count": pnic_down_count,
                "vswitch_uplink_issue_count": physical_nic_link_issue_count,
                "affected_switches": self._affected_switches_for_uplinks(host, [item["device"] for item in nic_detail]),
                "affected_uplinks": [item["device"] for item in nic_detail],
                "vmkernel_mtu_values": self._vmkernel_mtu_values(host),
                "vmotion_vmk_count": self._vmotion_vmk_count(host),
                "vmkernel_adapters": vmkernel_adapters,
                "vsan_vmk_adapters": vsan_vmk_adapters,
                "management_uplink_count": self._management_uplink_count(host),
                "host_certificate_days_remaining": certificate_info.get("days_remaining"),
                "host_certificate_not_after": certificate_info.get("not_after"),
                "host_certificate_subject": certificate_info.get("subject"),
                "host_certificate_issuer": certificate_info.get("issuer"),
                "host_certificate_not_before": certificate_info.get("not_before"),
                "host_certificate_san": certificate_info.get("san"),
                "host_certificate_fingerprint": certificate_info.get("fingerprint"),
                "host_certificate_probe_method": certificate_info.get("probe_method"),
                "host_certificate_probe_status": certificate_info.get("probe_status"),
                **license_info,
                "host_license_assigned": license_info.get("host_license_assigned"),
                "host_license_name": license_info.get("host_license_name"),
                "host_license_edition": license_info.get("host_license_edition"),
                "host_license_is_evaluation": license_info.get("host_license_is_evaluation"),
                "host_license_expiration_date": license_info.get("host_license_expiration_date"),
                "host_license_expiration_days": license_info.get("host_license_expiration_days"),
                "host_license_probe_status": license_info.get("host_license_probe_status"),
                "portgroup_security_issue_count": None
                if portgroup_security_issues is None
                else len(portgroup_security_issues),
                "portgroup_security_high_risk_count": None
                if portgroup_security_issues is None
                else sum(1 for item in portgroup_security_issues if item.get("risk_level") == "P2"),
                "portgroup_security_issues": portgroup_security_issues,
                "host_hardware_health_issue_count": None
                if hardware_health_issues is None
                else len(hardware_health_issues),
                "host_hardware_health_red_count": None
                if hardware_health_issues is None
                else sum(1 for item in hardware_health_issues if str(item.get("status", "")).lower() == "red"),
                "host_hardware_health_issues": hardware_health_issues,
                "host_power_policy": power_policy.get("policy"),
                "host_power_policy_high_performance": power_policy.get("high_performance"),
                "host_pcpu_count": resource_allocation.get("pcpu_count"),
                "host_memory_capacity_mb": resource_allocation.get("memory_capacity_mb"),
                "host_vcpu_allocated": resource_allocation.get("vcpu_allocated"),
                "host_memory_allocated_mb": resource_allocation.get("memory_allocated_mb"),
                "host_vcpu_to_pcpu_ratio": resource_allocation.get("vcpu_to_pcpu_ratio"),
                "host_memory_allocation_ratio": resource_allocation.get("memory_allocation_ratio"),
                "host_resource_overcommit": resource_allocation.get("resource_overcommit"),
                "portgroup_security_collector_source": PORTGROUP_SECURITY_COLLECTOR_SOURCE,
                "hardware_health_collector_source": hardware_source,
                **checks,
                "power_policy_collector_source": POWER_POLICY_COLLECTOR_SOURCE,
                "host_resource_collector_source": HOST_RESOURCE_COLLECTOR_SOURCE,
                "host_resource_allocation_scope": HOST_RESOURCE_ALLOCATION_SCOPE,
            },
        }

    def _host_maintenance_checks(self, host, config):
        checks = {}
        if self._check_paths & {_NTP_SERVICE_PATH, "host_dns_server_count"}:
            checks.update(maintenance_sdk.host_time_dns(config))
        if "host_clock_offset_seconds" in self._check_paths:
            checks["host_clock_offset_seconds"] = maintenance_sdk.host_clock_offset(host, self._vcenter_clock)
        if "host_unplanned_restart_count" in self._check_paths:
            observation = self._restarts.get(str(host._moId))
            if observation is not None:
                checks.update(observation, host_unplanned_restart=observation["host_unplanned_restart_count"] > 0)
        return checks

    def _datastore_object(
        self,
        datastore: Any,
        perf: "_PerformanceSampler | None" = None,
        vsan_inventory: dict[str, Any] | None = None,
        *,
        alarm_count: int | None = None,
    ) -> dict[str, Any]:
        summary = datastore.summary
        capacity = getattr(summary, "capacity", None)
        free = getattr(summary, "freeSpace", None)
        uncommitted = getattr(summary, "uncommitted", None)
        has_usage = bool(capacity) and free is not None
        used_percent = round(((capacity - free) / capacity) * 100, 2) if has_usage else None
        free_percent = round((free / capacity) * 100, 2) if has_usage else None
        mounts = self._datastore_mounts(datastore)
        attached_host_count = None if mounts is None else len(mounts)
        latency = self._safe_call(self._datastore_latency, datastore, summary, mounts, perf, default={}, context="datastore.latency")
        path_counts = self._datastore_path_state_counts(datastore)
        filesystem_type, filesystem_version = self._datastore_filesystem(datastore)
        host_names = self._datastore_host_names(datastore)
        cluster_names = self._datastore_cluster_names(datastore)
        datastore_type = str(getattr(summary, "type", "") or filesystem_type or "")
        datastore_is_vsan = self._datastore_is_vsan(datastore, datastore_type)
        datastore_is_local = self._datastore_is_local(datastore, datastore_type)
        datastore_cross_cluster_shared = self._datastore_cross_cluster_shared(datastore, datastore_type, cluster_names) if mounts is not None else None
        vsan_capacity_issue = None if used_percent is None or datastore_is_vsan is None else (
            datastore_is_vsan and used_percent >= VSAN_DATASTORE_USED_WARNING_PERCENT
        )
        vsan_info = self._vsan_datastore_info(
            datastore_is_vsan,
            cluster_names,
            used_percent,
            self._bytes_to_gb(free),
            self._bytes_to_gb(capacity),
            vsan_capacity_issue,
            vsan_inventory,
        )
        return {
            "object_type": "Datastore",
            "object_key": str(datastore._moId),
            "object_name": summary.name,
            "object_path": self._inventory_path(datastore),
            "properties": {
                "asset_location": self._datastore_location(datastore),
                "used_percent": used_percent,
                "accessible": getattr(summary, "accessible", None),
                "free_percent": free_percent,
                "latency_avg_ms": None,
                "latency_host_name": None,
                "latency_operation": None,
                **latency,
                "alarm_count": alarm_count,
                "attached_host_count": attached_host_count,
                "datastore_multipath_applicable": self._datastore_multipath_applicable(datastore_type, attached_host_count),
                "datastore_multipath_issue_count": None if path_counts is None else path_counts["issue_count"],
                "datastore_active_path_count": None if path_counts is None else path_counts["active_count"],
                "datastore_total_path_count": None if path_counts is None else path_counts["total_count"],
                "datastore_path_issue_detail": [] if path_counts is None else path_counts["issue_detail"],
                "datastore_paths_all_down": path_counts is not None and path_counts["all_paths_down"],
                "datastore_paths_degraded": path_counts is not None and path_counts["issue_count"] > 0,
                "thin_provisioning_overcommit_ratio": self._thin_overcommit_ratio(capacity, free, uncommitted),
                "datastore_filesystem_type": filesystem_type,
                "datastore_filesystem_version": filesystem_version,
                "datastore_filesystem_legacy": self._datastore_filesystem_legacy(filesystem_type, filesystem_version),
                "datastore_type": datastore_type or None,
                "datastore_capacity_gb": self._bytes_to_gb(capacity),
                "datastore_free_gb": self._bytes_to_gb(free),
                "datastore_used_gb": self._bytes_to_gb(capacity - free) if has_usage else None,
                "datastore_is_vsan": datastore_is_vsan,
                "datastore_is_local": datastore_is_local,
                "datastore_host_names": host_names if mounts is not None else None,
                "datastore_host_count": len(host_names) if mounts is not None else None,
                "datastore_cluster_names": cluster_names if mounts is not None else None,
                "datastore_cluster_count": len(cluster_names) if mounts is not None else None,
                "datastore_cross_cluster_shared": datastore_cross_cluster_shared,
                "vsan_used_percent": vsan_info.get("vsan_used_percent"),
                "vsan_free_gb": vsan_info.get("vsan_free_gb"),
                "vsan_capacity_issue": vsan_info.get("vsan_capacity_issue"),
                "vsan_capacity_status": vsan_info.get("vsan_capacity_status"),
                "vsan_api_status": vsan_info.get("vsan_api_status"),
                "vsan_collection_error": vsan_info.get("vsan_collection_error"),
                "vsan_cluster_enabled": vsan_info.get("vsan_cluster_enabled"),
                "vsan_cluster_names": vsan_info.get("vsan_cluster_names"),
                "vsan_health_issue_count": vsan_info.get("vsan_health_issue_count"),
                "vsan_disk_health_issue_count": vsan_info.get("vsan_disk_health_issue_count"),
                "vsan_object_health_issue_count": vsan_info.get("vsan_object_health_issue_count"),
                "vsan_resync_object_count": vsan_info.get("vsan_resync_object_count"),
                "vsan_resync_bytes": vsan_info.get("vsan_resync_bytes"),
                "vsan_architecture": vsan_info.get("vsan_architecture"),
                "vsan_disk_group_count": vsan_info.get("vsan_disk_group_count"),
                "vsan_cache_disk_count": vsan_info.get("vsan_cache_disk_count"),
                "vsan_capacity_disk_count": vsan_info.get("vsan_capacity_disk_count"),
                "vsan_disk_topology": vsan_info.get("disk_topology"),
                "vsan_native_capacity": vsan_info.get("native_capacity"),
                "vsan_object_count": vsan_info.get("vsan_object_count"),
                "vsan_vmdk_count": vsan_info.get("vsan_vmdk_count"),
                "vsan_policy_noncompliant_count": vsan_info.get("vsan_policy_noncompliant_count"),
                "vsan_policy_checked_count": vsan_info.get("vsan_policy_checked_count"),
                 "vsan_policy_compliant_count": vsan_info.get("vsan_policy_compliant_count"),
                 "vsan_policy_unknown_count": vsan_info.get("vsan_policy_unknown_count"),
                 "storage_policy_summary": vsan_info.get("storage_policy_summary"),
                "vsan_issue_count": vsan_info.get("vsan_issue_count"),
                "vsan_standard_health": vsan_info.get("vsan_standard_health"),
                "vsan_health_issues": vsan_info.get("vsan_health_issues"),
                "vsan_disk_health_issues": vsan_info.get("vsan_disk_health_issues"),
                "vsan_object_health_issues": vsan_info.get("vsan_object_health_issues"),
                "vsan_physical_disks": vsan_info.get("vsan_physical_disks"),
                "vsan_collector_source": VSAN_COLLECTOR_SOURCE,
                "local_datastore_collector_source": LOCAL_DATASTORE_COLLECTOR_SOURCE,
                "datastore_cluster_collector_source": DATASTORE_CLUSTER_COLLECTOR_SOURCE,
            },
        }

    def _vm_vmdk_inventory(self, vm: Any, vim: Any, compliance=None) -> list[dict[str, Any]] | None:
        devices = self._vm_devices(vm)
        if devices is None:
            return None
        virtual_disks = [device for device in devices if isinstance(device, vim.vm.device.VirtualDisk)]
        if compliance is None:
            compliance = self._rest_storage_policy_compliance(vm)
        disks = compliance.get("disks") if isinstance(compliance, dict) else {}
        result: list[dict[str, Any]] = []
        for device in virtual_disks:
            backing = getattr(device, "backing", None)
            datastore = getattr(backing, "datastore", None) if backing else None
            capacity_kb = getattr(device, "capacityInKB", None)
            disk_key = str(getattr(device, "key", ""))
            compliance_info = disks.get(disk_key) if isinstance(disks, dict) else None
            result.append({
                "device_key": getattr(device, "key", None),
                "unit_number": getattr(device, "unitNumber", None),
                "label": getattr(getattr(device, "deviceInfo", None), "label", None),
                "capacity_bytes": int(capacity_kb) * 1024 if capacity_kb is not None else None,
                "file_name": getattr(backing, "fileName", None) if backing else None,
                "datastore": getattr(datastore, "name", getattr(datastore, "_moId", None)) if datastore else None,
                "disk_mode": getattr(backing, "diskMode", None) if backing else None,
                "thin_provisioned": getattr(backing, "thinProvisioned", None) if backing else None,
                "eagerly_scrub": getattr(backing, "eagerlyScrub", None) if backing else None,
                "uuid": getattr(backing, "uuid", None) if backing else None,
                "backing_object_id": getattr(backing, "backingObjectId", None) if backing else None,
                 "compatibility_mode": getattr(backing, "compatibilityMode", None) if backing else None,
                 "storage_policy": self._rest_policy_item(compliance_info)
                 or getattr(self, "_vsan_policy_by_object_uuid", {}).get(str(getattr(backing, "backingObjectId", "") or "")),
             })
        return result

    def _rest_policy_item(self, value: Any) -> dict[str, Any] | None:
        if not isinstance(value, dict):
            return None
        policy_id = value.get("policy")
        return {"status": value.get("status"), "policy": policy_id, "policy_name": self._rest_policy_name(policy_id), "check_time": value.get("check_time"), "failure_cause": value.get("failure_cause") or [], "native": dict(value)}

    def _rest_policy_name(self, policy_id: Any) -> str | None:
        if not policy_id:
            return None
        key = str(policy_id)
        if key in self._rest_policy_names:
            return self._rest_policy_names[key]
        if not self._rest_policy_catalog_loaded and self._rest_policy_circuit is None and self._service_instance is not None:
            self._rest_policy_catalog_loaded = True
            try:
                payload = self._measure_collection("storage_policy", self._rest_get_json, "/api/vcenter/storage/policies")
                for item in payload if isinstance(payload, list) else []:
                    if isinstance(item, dict) and item.get("policy"):
                        identifier = str(item["policy"])
                        self._rest_policy_names[identifier] = str(item.get("name") or identifier)
            except Exception as exc:  # noqa: BLE001 - ID remains useful if optional lookup is unavailable
                if self._rest_policy_circuit is None:
                    self._record_collection_warning("storage_policy_names", exc)
        return self._rest_policy_names.setdefault(key, key)

    def _vm_on_vsan(self, vm: Any) -> bool | None:
        datastores = self._safe_sequence(self._safe_getattr(vm, "datastore"), "storage_policy.vm_datastore")
        if datastores is None:
            return None
        complete = True
        for datastore in datastores:
            summary = self._safe_getattr(datastore, "summary", context="storage_policy.datastore.summary")
            kind = self._safe_getattr(summary, "type", context="storage_policy.datastore.type")
            if kind and str(kind).casefold() == "vsan":
                return True
            if not kind:
                complete = False
        return False if complete else None

    @staticmethod
    def _policy_path(vm_id: str) -> str:
        return f"/api/vcenter/vm/{urllib.parse.quote(vm_id, safe='')}/storage/policy/compliance"

    @staticmethod
    def _missing_policy() -> dict[str, Any]:
        return {
            "collection_status": "not_collected", "overall_compliance": None,
            "vm_home": None, "disks": None, "source": _REST_POLICY_SOURCE,
        }

    def _remember_rest_policy(self, vm_id: str, payload=None, error=None) -> dict[str, Any]:
        normalized = self._missing_policy()
        try:
            if error is not None:
                raise error
            if isinstance(payload, dict):
                normalized.update(
                    collection_status="collected", overall_compliance=payload.get("overall_compliance"),
                    vm_home=self._rest_policy_item(payload.get("vm_home")),
                    disks=payload.get("disks") if isinstance(payload.get("disks"), dict) else None,
                )
        except Exception as exc:  # noqa: BLE001 - policy is an independent module
            normalized["collection_status"] = self._exception_status(exc)
            if self._rest_policy_circuit is None:
                self._record_collection_warning("storage_policy:" + vm_id, exc)
        self._rest_policy_cache[vm_id] = normalized
        self._rest_policy_status = {"collection_status": normalized["collection_status"], "source": _REST_POLICY_SOURCE}
        return normalized

    def _rest_storage_policy_compliance(self, vm: Any) -> dict[str, Any]:
        vm_id = str(getattr(vm, "_moId", "") or "")
        if vm_id in self._rest_policy_cache:
            return self._rest_policy_cache[vm_id]
        eligible = self._vm_on_vsan(vm)
        if eligible is False:
            return {"collection_status": "not_applicable", "disks": {}, "source": _REST_POLICY_SOURCE}
        if eligible is None or not vm_id or self._service_instance is None:
            return self._missing_policy()
        if self._rest_policy_circuit is not None:
            self._rest_policy_skipped.add(vm_id)
            return self._missing_policy()
        try:
            payload = self._measure_collection("storage_policy", self._rest_get_json, self._policy_path(vm_id), object_count=1)
        except Exception as exc:  # noqa: BLE001 - retain the API status for this VM
            return self._remember_rest_policy(vm_id, error=exc)
        return self._remember_rest_policy(vm_id, payload)

    def _prefetch_rest_storage_policies(self, vms: list[Any]) -> None:
        from vstacklens.collection.property_snapshot import SnapshotCancelledError

        targets = {
            str(vm._moId): vm for vm in vms
            if getattr(vm, "_moId", None) and str(vm._moId) not in self._rest_policy_cache
        }
        total = len(targets)
        self._emit_count("collecting_storage_policy", 0, total, 53)
        if not targets or self._service_instance is None:
            return
        if self.cancel_requested():
            raise SnapshotCancelledError("存储策略读取已取消")
        first, *pending = targets
        # Establish the existing session and circuit breaker before opening more requests.
        self._rest_storage_policy_compliance(targets[first])
        self._emit_count("collecting_storage_policy", 1, total, 53)
        if not pending or not self._rest_session_id or self._rest_policy_circuit:
            if self._rest_policy_circuit:
                self._rest_policy_skipped.update(pending)
            return

        headers = {"Accept": "application/json", "vmware-api-session-id": self._rest_session_id}
        workers = min(len(pending), _REST_POLICY_WORKERS)
        connections = [self._new_rest_connection() for _ in range(workers)]
        try:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                for offset in range(0, len(pending), workers):
                    if self.cancel_requested():
                        raise SnapshotCancelledError("存储策略读取已取消")
                    if self._rest_policy_circuit:
                        self._rest_policy_skipped.update(pending[offset:])
                        break
                    batch = pending[offset:offset + workers]
                    if self._metrics is not None:
                        self._metrics.count("rest_calls", len(batch))
                        self._metrics.count("object_count", len(batch))
                    futures = [
                        executor.submit(self._read_rest_response, connection, "GET", self._policy_path(vm_id), headers)
                        for vm_id, connection in zip(batch, connections)
                    ]
                    for vm_id, future in zip(batch, futures, strict=True):
                        try:
                            payload = future.result()
                        except Exception as exc:  # noqa: BLE001 - every issued GET has its own outcome
                            self._trip_policy_circuit(exc)
                            self._remember_rest_policy(vm_id, error=exc)
                        else:
                            self._remember_rest_policy(vm_id, payload)
                    self._emit_count("collecting_storage_policy", offset + len(batch) + 1, total, 53)
        finally:
            for connection in connections:
                connection.close()

    def _new_rest_connection(self):
        return http.client.HTTPSConnection(
            self.host, self.port, timeout=self.timeout, context=tls_policy.create_ssl_context(),
        )

    @staticmethod
    def _read_rest_response(connection, method, path, headers):
        try:
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            payload = response.read()
        except (OSError, http.client.HTTPException):
            connection.close()
            raise
        if response.status >= 400:
            raise urllib.error.HTTPError(path, response.status, response.reason, None, None)
        return json.loads(payload.decode("utf-8")) if payload else None

    def _rest_request(self, method: str, path: str, headers: dict[str, str]):
        if self._rest_connection is None:
            self._rest_connection = self._new_rest_connection()
        if self._metrics is not None:
            self._metrics.count("rest_calls")
        return self._read_rest_response(self._rest_connection, method, path, headers)

    def _close_rest_connection(self) -> None:
        connection, self._rest_connection = self._rest_connection, None
        if connection is not None:
            connection.close()

    def _rest_session_headers(self) -> dict[str, str]:
        if self._rest_session_id is None:
            token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            session = self._rest_request("POST", "/api/session", {"Authorization": f"Basic {token}", "Accept": "application/json"})
            if not isinstance(session, str) or not session.strip():
                raise RuntimeError("REST 登录未返回会话标识")
            self._rest_session_id = session
        return {"Accept": "application/json", "vmware-api-session-id": self._rest_session_id}

    def _trip_policy_circuit(self, error: Exception) -> None:
        if self._rest_policy_circuit is not None:
            return
        if isinstance(error, urllib.error.HTTPError) and error.code in {401, 404, 503}:
            self._rest_policy_circuit = (f"http_{error.code}", type(error).__name__)
        elif isinstance(error, TimeoutError):
            self._rest_policy_circuit = ("timeout", type(error).__name__)

    def _rest_get_json(self, path: str):
        if self._rest_policy_circuit is not None:
            raise RuntimeError("存储策略接口已停止查询")
        try:
            headers = self._rest_session_headers()
        except Exception as exc:
            self._rest_policy_circuit = ("login_failed", type(exc).__name__)
            self._close_rest_connection()
            raise
        try:
            return self._rest_request("GET", path, headers)
        except Exception as exc:
            self._trip_policy_circuit(exc)
            if self._rest_policy_circuit is not None:
                self._close_rest_connection()
            raise

    def _collect_appliance_checks(self, version) -> dict[str, Any]:
        from vstacklens.collection.property_snapshot import SnapshotCancelledError

        now = datetime.now(UTC)
        checks = {
            "vc_backup_state": (vcenter_appliance.backup_check, now),
            "vc_partition_max_used_percent": (vcenter_appliance.partition_check, now, version),
            "vc_auto_service_issue_count": (vcenter_appliance.service_check,),
        }
        if vcenter_appliance.supports_certificate_checks(version):
            checks.update(
                vc_sts_days_remaining=(vcenter_appliance.signing_certificate_check, self._decode_appliance_certificate),
                vc_trusted_root_days_remaining=(vcenter_appliance.trusted_roots_check, self._decode_appliance_certificate),
            )
        pending = [task for key, task in checks.items() if key in self._check_paths]
        if not pending:
            return {}
        if self.cancel_requested():
            raise SnapshotCancelledError("vCenter 维护检查已取消")
        if self._rest_policy_circuit and self._rest_policy_circuit[0] == "login_failed":
            return {}
        try:
            headers = self._rest_session_headers()
        except Exception as exc:  # noqa: BLE001 - the appliance may deny the session
            self._collection_diagnostics.append({"context": "appliance.session", "error_type": type(exc).__name__})
            return {}

        circuit = False

        def read(path):
            nonlocal circuit
            if self.cancel_requested():
                raise SnapshotCancelledError("vCenter 维护检查已取消")
            if circuit:
                return None
            try:
                return self._rest_request("GET", path, headers)
            except Exception as exc:  # noqa: BLE001 - failed optional reads are insufficient evidence
                code = getattr(exc, "code", None)
                circuit = isinstance(exc, TimeoutError) or code == 401
                # Discard native response bodies, which can include backup destinations or names.
                self._collection_diagnostics.append({
                    "context": "appliance.read", "endpoint": path.partition("?")[0],
                    "http_status": code, "error_type": type(exc).__name__,
                })
                return None

        collected = {}
        self._emit_count("collecting_appliance", 0, len(pending), 54)
        for index, (check, *args) in enumerate(pending, start=1):
            collected.update(check(read, *args))
            self._emit_count("collecting_appliance", index, len(pending), 54)
        if self._metrics is not None:
            self._metrics.count("object_count", len(pending))
        return collected

    def _decode_appliance_certificate(self, text):
        marker = "-----BEGIN CERTIFICATE-----"
        if marker in text:
            return self._host_pem_certificate(text)
        try:
            der = base64.b64decode("".join(text.split()), validate=True)
        except (ValueError, TypeError):
            return None
        if marker.encode("ascii") in der:
            return self._host_pem_certificate(der)
        decoded = maintenance_sdk.optional_read(self._decode_der_certificate, der)
        return self._certificate_details(decoded, der) if decoded else None

    def _vm_object(self, vm: Any, vim: Any, perf: "_PerformanceSampler | None" = None, content: Any | None = None) -> dict[str, Any]:
        snapshot_age_days_max = self._snapshot_age_days_max(vm)
        snapshot_details = self._snapshot_details(vm)
        guest = getattr(vm, "guest", None)
        runtime = getattr(vm, "runtime", None)
        config = getattr(vm, "config", None)
        power_state = getattr(runtime, "powerState", None) or None
        template = getattr(config, "template", None)
        sampled = perf if power_state != "poweredOff" and template is not True else None
        cpu_allocation = getattr(config, "cpuAllocation", None)
        memory_allocation = getattr(config, "memoryAllocation", None)
        cpu_reservation_mhz = self._resource_reservation(cpu_allocation)
        memory_reservation_mb = self._resource_reservation(memory_allocation)
        cpu_limit_mhz = self._resource_limit(cpu_allocation)
        memory_limit_mb = self._resource_limit(memory_allocation)
        hardware = getattr(config, "hardware", None) if config else None
        vcpu_count = getattr(hardware, "numCPU", None) if hardware else None
        memory_configured_mb = getattr(hardware, "memoryMB", None) if hardware else None
        hardware_version = getattr(config, "version", None) if config else None
        snapshot_chain_depth = self._snapshot_chain_depth(vm)
        disk_profile = self._vm_disk_profile(vm, vim)
        policy_compliance = self._measure_collection("storage_policy", self._rest_storage_policy_compliance, vm)
        vmdk_inventory = self._vm_vmdk_inventory(vm, vim, policy_compliance)
        tools_installed, tools_install_status = self._vmware_tools_install_state(guest)
        numa_affinity = self._numa_affinity(vm)
        datastore_profile = self._vm_datastore_profile(vm)
        guest_os_actual = self._vm_guest_os_actual(guest)
        guest_os_configured = self._vm_guest_os_configured(config)
        tools_running_status = getattr(guest, "toolsRunningStatus", None)
        tools_version_status = getattr(guest, "toolsVersionStatus2", None)
        guest_os_tools_running = None if not tools_running_status else tools_running_status == "guestToolsRunning"
        summary = getattr(vm, "summary", None)
        quick_stats = getattr(summary, "quickStats", None)
        cpu_usage_mhz = getattr(quick_stats, "overallCpuUsage", None) if quick_stats else None
        memory_usage_mb = getattr(quick_stats, "hostMemoryUsage", None) if quick_stats else None
        storage_summary = getattr(summary, "storage", None)
        storage_committed_bytes = getattr(storage_summary, "committed", None) if storage_summary else None
        iso_paths = self._vm_iso_paths(getattr(hardware, "device", None), vim)
        iso_mounted = None if iso_paths is None else bool(iso_paths)
        vm_identity = capture_vm_identity(vm, config=config)
        guest_identity = {
            **vm_identity,
            "guest_ip": self._safe_getattr(guest, "ipAddress", context="vm.guest.ipAddress"),
            "guest_hostname": self._safe_getattr(guest, "hostName", context="vm.guest.hostName"),
        }
        system_vm = classify_system_vm(vm.name, guest_identity, vcenter_addresses=self._vcenter_guest_addresses)
        disk_space = {}
        if "guest_disk_min_free_percent" in self._check_paths:
            disk_space = maintenance_sdk.guest_disk_space(guest, power_state, template, system_vm.recognized, tools_installed)
        return {
            "object_type": "VirtualMachine",
            "object_key": str(vm._moId),
            "object_name": vm.name,
            "object_path": self._inventory_path(vm),
            "properties": {
                "asset_location": self._vm_location(vm),
                "snapshot_age_days_max": snapshot_age_days_max,
                "snapshots": snapshot_details,
                "snapshot_chain_depth": snapshot_chain_depth,
                "power_state": power_state,
                "tools_running": guest_os_tools_running,
                "tools_outdated": None if not tools_version_status else tools_version_status in {"guestToolsNeedUpgrade", "guestToolsSupportedOld"},
                "vmware_tools_installed": tools_installed,
                "tools_install_status": tools_install_status,
                "cpu_ready_percent": sampled.metric(vm, "cpu_ready_percent", vcpu_count=vcpu_count) if sampled else None,
                "swap_or_balloon_mb": sampled.metric(vm, "swap_or_balloon_mb") if sampled else None,
                "cpu_usage_mhz": int(cpu_usage_mhz) if isinstance(cpu_usage_mhz, (int, float)) else None,
                "memory_usage_mb": int(memory_usage_mb) if isinstance(memory_usage_mb, (int, float)) else None,
                "vm_memory_configured_mb": memory_configured_mb,
                "_desktop_enrichment_fields": ["vm_memory_configured_mb"],
                "storage_committed_bytes": int(storage_committed_bytes) if isinstance(storage_committed_bytes, (int, float)) else None,
                "iso_mounted": iso_mounted,
                "iso_paths": iso_paths,
                "is_template": bool(template) if template is not None else None,
                "cpu_reservation_mhz": cpu_reservation_mhz,
                "memory_reservation_mb": memory_reservation_mb,
                "vm_reservation_too_high": self._vm_reservation_too_high(
                    cpu_reservation_mhz,
                    memory_reservation_mb,
                    vcpu_count,
                    memory_configured_mb,
                ),
                "cpu_limit_mhz": cpu_limit_mhz,
                "memory_limit_mb": memory_limit_mb,
                "vm_resource_limit_present": self._vm_resource_limit_present(cpu_limit_mhz, memory_limit_mb),
                "vcpu_count": vcpu_count,
                "thin_disk_count": None if disk_profile is None else disk_profile["thin_disk_count"],
                "nonpersistent_disk_count": None if disk_profile is None else disk_profile["nonpersistent_disk_count"],
                "disk_provisioning_modes": None if disk_profile is None else disk_profile["disk_provisioning_modes"],
                "vmdk_inventory": vmdk_inventory,
                "vmdk_count": None if vmdk_inventory is None else len(vmdk_inventory),
                "storage_policy_compliance": policy_compliance,
                "storage_policy_collection_status": policy_compliance.get("collection_status"),
                "storage_policy_source": policy_compliance.get("source"),
                "numa_affinity_configured": numa_affinity["configured"],
                "numa_affinity_nodes": numa_affinity["nodes"],
                "hardware_version": hardware_version,
                "hardware_version_number": self._hardware_version_number(hardware_version),
                "needs_consolidation": self._needs_consolidation(runtime),
                "invalid_network_count": self._invalid_network_count(vm, vim),
                "orphaned_or_inaccessible": self._orphaned_or_inaccessible(vm),
                "passthrough_device_count": self._passthrough_device_count(vm, vim),
                "powered_off_days": self._powered_off_days(vm, power_state),
                "is_system_vm": system_vm.recognized,
                "vm_identity": vm_identity,
                **disk_space,
                "datastore_names": datastore_profile.get("datastore_names"),
                "local_datastore_names": datastore_profile.get("local_datastore_names"),
                "vm_on_local_datastore": datastore_profile.get("vm_on_local_datastore"),
                "guest_os_actual": guest_os_actual,
                "guest_os_configured": guest_os_configured,
                "guest_os_tools_running": guest_os_tools_running,
                "guest_os_mismatch": self._guest_os_mismatch(guest_os_actual, guest_os_configured, guest_os_tools_running),
                "guest_os_collector_source": GUEST_OS_COLLECTOR_SOURCE,
                "local_datastore_collector_source": LOCAL_DATASTORE_COLLECTOR_SOURCE,
            },
        }

    def _cluster_evc_mode(self, summary: Any, config: Any) -> str | None:
        for source in (config, summary):
            value = getattr(source, "evcModeKey", None) or getattr(source, "currentEVCModeKey", None)
            if value:
                return str(value)
        return None

    def _ha_heartbeat_datastore_count(self, das: Any) -> int | None:
        if das is None:
            return None
        datastores = getattr(das, "heartbeatDatastore", None)
        if datastores is None:
            return None
        return len(datastores or [])

    def _ha_heartbeat_datastore_names(self, das: Any) -> list[str] | None:
        if das is None:
            return None
        datastores = getattr(das, "heartbeatDatastore", None)
        if datastores is None:
            return None
        return [str(getattr(datastore, "name", getattr(datastore, "_moId", ""))) for datastore in datastores or []]

    def _ha_isolation_response(self, das: Any) -> str | None:
        if das is None:
            return None
        default_settings = getattr(das, "defaultVmSettings", None)
        response = getattr(default_settings, "isolationResponse", None) if default_settings else None
        return str(response) if response is not None else None

    def _maintenance_hosts(self, hosts: list[Any] | None) -> list[str] | None:
        if hosts is None:
            return None
        maintenance = []
        for host in hosts:
            runtime = self._safe_getattr(host, "runtime", context="host.runtime")
            state = self._safe_getattr(runtime, "inMaintenanceMode", context="host.inMaintenanceMode")
            if state is None:
                return None
            if state:
                maintenance.append(str(getattr(host, "name", getattr(host, "_moId", "unknown"))))
        return maintenance

    def _host_cpu_models(self, hosts: list[Any] | None) -> list[str] | None:
        if hosts is None:
            return None
        models: set[str] = set()
        for host in hosts:
            hardware = getattr(getattr(host, "summary", None), "hardware", None)
            model = getattr(hardware, "cpuModel", None) if hardware else None
            if not model:
                return None
            models.add(str(model))
        return sorted(models)

    def _host_memory_capacity_gb_values(self, hosts: list[Any] | None) -> list[int] | None:
        if hosts is None:
            return None
        values: list[int] = []
        for host in hosts:
            hardware = getattr(getattr(host, "summary", None), "hardware", None)
            memory_size = getattr(hardware, "memorySize", None) if hardware else None
            if memory_size is None:
                return None
            values.append(round(int(memory_size) / (1024**3)))
        return values or None

    def _skew_ratio(self, values: list[int] | None) -> float | None:
        if not values:
            return None
        minimum = min(values)
        maximum = max(values)
        if minimum <= 0:
            return None
        return round(((maximum - minimum) / minimum) * 100, 2)

    def _drs_disabled_rules(self, config: Any) -> list[str] | None:
        rules = getattr(config, "rule", None)
        if rules is None:
            return None
        disabled = []
        for rule in rules:
            enabled = getattr(rule, "enabled", None)
            if enabled is None:
                return None
            if not enabled:
                disabled.append(str(getattr(rule, "name", getattr(rule, "key", "未命名规则"))))
        return disabled

    def _cluster_vmotion_enabled_host_count(self, hosts: list[Any]) -> int | None:
        if not hosts:
            return None
        enabled = 0
        for host in hosts:
            vmotion_vmk_count = self._vmotion_vmk_count(host)
            if vmotion_vmk_count is None:
                return None
            if vmotion_vmk_count > 0:
                enabled += 1
        return enabled

    def _missing_vmotion_hosts(self, hosts: list[Any]) -> list[str] | None:
        if not hosts:
            return None
        missing: list[str] = []
        for host in hosts:
            vmotion_vmk_count = self._vmotion_vmk_count(host)
            if vmotion_vmk_count is None:
                return None
            if vmotion_vmk_count < 1:
                missing.append(str(getattr(host, "name", getattr(host, "_moId", "unknown"))))
        return missing

    def _service_running(self, services: Any, key: str) -> bool | None:
        if services is None:
            return None
        service_list = getattr(services, "service", None)
        if service_list is None:
            return None
        keys_complete = True
        for service in service_list:
            service_key = getattr(service, "key", None)
            if service_key == key:
                return getattr(service, "running", None)
            if not service_key:
                keys_complete = False
        return False if keys_complete else None

    def _host_advanced_options(self, host: Any) -> dict[str, Any] | None:
        option_values = getattr(getattr(host, "config", None), "option", None)
        if option_values is None:
            option_manager = getattr(getattr(host, "configManager", None), "advancedOption", None)
            if option_manager is None:
                return None
            try:
                option_values = option_manager.QueryOptions()
            except Exception:  # noqa: BLE001 - unavailable option manager should become missing data
                return None
        return {str(getattr(option, "key", "")): getattr(option, "value", None) for option in option_values or []}

    @staticmethod
    def _syslog_targets(options: dict[str, Any] | None) -> list[str] | None:
        if options is None:
            return None
        value = options.get("Syslog.global.logHost")
        if value is None:
            return []
        return [item.strip() for item in str(value).replace(";", ",").split(",") if item.strip()]

    def _firewall_default_incoming_blocked(self, host: Any) -> bool | None:
        firewall = getattr(getattr(host, "config", None), "firewall", None)
        default_policy = getattr(firewall, "defaultPolicy", None) if firewall else None
        if default_policy is None:
            return None
        value = getattr(default_policy, "incomingBlocked", None)
        return bool(value) if value is not None else None

    def _host_log_core_dump_config(self, host: Any, options: dict[str, Any] | None, syslog_targets: list[str] | None) -> dict[str, Any]:
        if syslog_targets is None or options is None:
            return {"configured": None, "detail": "当前 vCenter 未返回 Syslog 或高级选项字段"}
        log_dir = str(options.get("Syslog.global.logDir") or "").strip()
        persistent_log = bool(syslog_targets) or bool(log_dir and "scratch" not in log_dir.lower())
        core_dump = self._host_core_dump_configured(host, options)
        if core_dump is None:
            return {
                "configured": None,
                "detail": f"日志目标：{', '.join(syslog_targets) if syslog_targets else log_dir or '未配置'}；当前 vCenter 未返回核心转储配置字段",
            }
        return {
            "configured": bool(persistent_log and core_dump),
            "detail": (
                f"日志目标：{', '.join(syslog_targets) if syslog_targets else log_dir or '未配置'}；"
                f"核心转储：{'已配置' if core_dump else '未配置'}"
            ),
        }

    def _host_core_dump_configured(self, host: Any, options: dict[str, Any]) -> bool | None:
        diagnostic = getattr(getattr(host, "configManager", None), "diagnosticSystem", None)
        if diagnostic is not None:
            try:
                config = diagnostic.QueryConfig()
            except Exception:  # noqa: BLE001 - diagnostic manager may be unavailable
                config = None
            if config is not None:
                for attr in ("activePartition", "configuredDumpPartition"):
                    value = getattr(config, attr, None)
                    if value:
                        return True
                network = getattr(config, "networkDumpConfig", None)
                if network is not None:
                    enabled = getattr(network, "enabled", None)
                    if enabled is not None:
                        return bool(enabled)
        coredump_keys = [
            "UserVars.CoredumpEnabled",
            "VMkernel.Boot.autoCreateDumpFile",
            "VMkernel.Boot.createDumpFile",
        ]
        values = [options.get(key) for key in coredump_keys if key in options]
        if not values:
            return None
        return any(str(value).strip().lower() in {"1", "true", "yes"} for value in values)

    def _physical_nic_details(
        self,
        host: Any,
        distributed_portgroups: list[Any] | None = None,
        *,
        switch_bindings=None,
    ) -> list[dict[str, Any]] | None:
        network = getattr(getattr(host, "config", None), "network", None)
        if network is None:
            return None
        pnics = getattr(network, "pnic", None)
        if pnics is None:
            return None
        if switch_bindings is None:
            switch_bindings = self._physical_nic_switch_bindings(network)
        usage = self._measure_collection("portgroups", self._host_portgroup_usage_context, host, network, distributed_portgroups)
        host_name = str(self._safe_getattr(host, "name", self._safe_getattr(host, "_moId", "host")) or "host")
        details: list[dict[str, Any]] = []
        for pnic in pnics:
            device = str(getattr(pnic, "device", "") or "").strip()
            if not device:
                continue
            link_speed = getattr(pnic, "linkSpeed", None)
            actual_speed_mb = self._pnic_speed_mb(getattr(link_speed, "speedMb", None)) if link_speed else None
            spec = getattr(pnic, "spec", None)
            configured_link_speed = getattr(spec, "linkSpeed", None) if spec else None
            configured_speed_mb = self._pnic_speed_mb(getattr(configured_link_speed, "speedMb", None)) if configured_link_speed else None
            assignments = switch_bindings.get(device, [])
            is_uplink = bool(assignments)
            portgroup_usage: list[dict[str, str]] = []
            unknown_reasons: list[str] = []
            for binding in assignments:
                switch_type = binding.get("type")
                switch_name = binding.get("name", "")
                if switch_type == "standard":
                    if switch_name in usage["unknown_standard_switches"] or "*" in usage["unknown_standard_switches"]:
                        unknown_reasons.append(f"标准交换机 {switch_name} 的端口组使用信息不完整")
                    for key in sorted(usage["used_standard_portgroups"]):
                        if key[0] != switch_name:
                            continue
                        group = usage["standard_portgroups"].get(key)
                        if group is None:
                            unknown_reasons.append(f"标准交换机 {switch_name} 的端口组 {key[1]} 未能解析")
                            continue
                        nic_order = self._effective_standard_nic_order(group, network)
                        role = self._standard_nic_role(device, nic_order)
                        if role in {"active", "standby"}:
                            portgroup_usage.append({"switch": switch_name, "portgroup": key[1], "role": role})
                        elif role is None:
                            unknown_reasons.append(f"标准交换机 {switch_name} 的端口组 {key[1]} teaming 信息不可用")
                elif switch_type == "distributed":
                    switch_uuid = str(binding.get("uuid", "") or "")
                    if switch_uuid in usage["unknown_distributed_switches"] or "*" in usage["unknown_distributed_switches"]:
                        unknown_reasons.append(f"分布式交换机 {switch_name} 的端口组使用信息不完整")
                    for key in sorted(usage["used_distributed_portgroups"]):
                        if key[0] != switch_uuid:
                            continue
                        group = usage["distributed_portgroups"].get(key)
                        if group is None:
                            unknown_reasons.append(f"分布式交换机 {switch_name} 的端口组 {key[1]} 未能解析")
                            continue
                        group_config = self._safe_getattr(group, "config", None)
                        group_name = str(
                            self._safe_getattr(group_config, "name", None)
                            or self._safe_getattr(group, "name", None)
                            or key[1]
                        )
                        uplink_name = binding.get("uplink_name")
                        if not uplink_name:
                            unknown_reasons.append(f"网卡 {device} 无法映射到分布式交换机上行链路名")
                            continue
                        uplink_order = self._effective_distributed_uplink_order(group)
                        role = self._distributed_uplink_role(uplink_name, uplink_order)
                        if role in {"active", "standby"}:
                            portgroup_usage.append({"switch": switch_name, "portgroup": group_name, "role": role})
                        elif role is None:
                            unknown_reasons.append(f"分布式交换机 {switch_name} 的端口组 {key[1]} teaming 信息不可用")
                else:
                    unknown_reasons.append(f"交换机 {switch_name} 的上行链路角色无法核实")

            portgroup_usage = self._dedupe_portgroup_usage(portgroup_usage)
            is_in_use = bool(portgroup_usage)
            usage_status = "in_use" if is_in_use else "unknown" if unknown_reasons else "unused"
            if usage_status == "unknown":
                reason = "; ".join(dict.fromkeys(unknown_reasons))
                self._record_collection_warning(
                    f"physical_nic_usage:{host_name}:{device}:{reason}",
                    RuntimeError("无法确认物理网卡是否被端口组使用"),
                )
            issue_codes: list[str] = []
            if is_in_use and link_speed is None:
                link_state = "down"
                assessment = "down"
                issue_codes.append("link_down")
            elif link_speed is None:
                link_state = "down"
                assessment = "unused" if usage_status == "unused" else "usage_unknown"
            elif not is_in_use:
                link_state = "up"
                assessment = "unused" if usage_status == "unused" else "usage_unknown"
            elif actual_speed_mb is None:
                link_state = "up"
                assessment = "speed_unknown"
            else:
                link_state = "up"
                if actual_speed_mb == 0:
                    issue_codes.append("speed_zero")
                if actual_speed_mb < 1000:
                    issue_codes.append("speed_below_1gbps")
                if configured_speed_mb is not None and actual_speed_mb != configured_speed_mb:
                    issue_codes.append("speed_mismatch")
                assessment = (
                    "speed_mismatch" if "speed_mismatch" in issue_codes
                    else "degraded" if issue_codes
                    else "up"
                )
            details.append(
                {
                    "device": device,
                    "is_uplink": is_uplink,
                    "is_in_use": is_in_use,
                    "usage_status": usage_status,
                    "switch_bindings": assignments,
                    "assigned_switches": [item["name"] for item in assignments],
                    "portgroup_usage": portgroup_usage,
                    "link_state": link_state,
                    "actual_speed_mb": actual_speed_mb,
                    "actual_duplex": getattr(link_speed, "duplex", None) if link_speed else None,
                    "configured_speed_mb": configured_speed_mb,
                    "configured_duplex": getattr(configured_link_speed, "duplex", None) if configured_link_speed else None,
                    "autonegotiation": None if spec is None else configured_link_speed is None,
                    "assessment": assessment,
                    "issue_codes": issue_codes,
                }
            )
        return details

    def _prepare_portgroup_usage_index(self, content, vim, hosts, vms, portgroups, progress=None, report_count=None) -> None:
        from vstacklens.collection.bulk_properties import read_properties
        from vstacklens.collection.property_snapshot import SnapshotCancelledError

        property_collector = self._safe_getattr(content, "propertyCollector", None)
        if report_count:
            report_count(0, len(hosts) + len(portgroups))
        if property_collector is None or not (vms or portgroups):
            return
        try:
            properties, missing_count = read_properties(property_collector, [
                (vim.VirtualMachine, ("runtime.host", "runtime.powerState", "config.template", "config.hardware.device"), vms),
                (vim.dvs.DistributedVirtualPortgroup, ("vm",), portgroups),
            ], self.cancel_requested, lambda: progress(50) if progress else None)
            for vm in vms:
                fields = self._projected_network_fields(properties, vm)
                key = self._network_object_id(vm)
                if fields.get("runtime.powerState") is not None:
                    self._vm_power_states[key] = fields["runtime.powerState"]
                if fields.get("config.template") is not None:
                    self._vm_template_states[key] = fields["config.template"]
            host_usage = {}
            for index, host in enumerate(hosts):
                if self.cancel_requested():
                    raise SnapshotCancelledError("端口组用法建索引已取消")
                if progress and index % 10 == 0:
                    progress(51)
                host_usage[self._network_object_id(host)] = self._host_vm_network_usage(host, properties)
                if report_count:
                    report_count(index + 1, len(hosts) + len(portgroups))
            groups, members, unknown = self._distributed_usage_index(portgroups, properties)
            if report_count:
                report_count(len(hosts) + len(portgroups), len(hosts) + len(portgroups))
            self._portgroup_usage_index = (host_usage, groups, members, unknown)
            if missing_count:
                self._collection_diagnostics.append({
                    "context": "portgroup_usage", "status": "fallback_fields", "missing_fields": missing_count,
                })
        except SnapshotCancelledError:
            raise
        except Exception as exc:
            self._collection_diagnostics.append({
                "context": "portgroup_usage", "status": "fallback", "error_type": type(exc).__name__,
            })

    @staticmethod
    def _network_object_id(obj):
        value = getattr(obj, "_moId", None)
        return str(value) if value else id(obj)

    @staticmethod
    def _projected_network_fields(properties, obj):
        from pyVmomi.VmomiSupport import ManagedObject
        from vstacklens.collection.bulk_properties import object_key

        return properties.get(object_key(obj), {}) if properties is not None and isinstance(obj, ManagedObject) else {}

    def _host_vm_network_usage(self, host, properties=None):
        standard = set()
        distributed = set()
        host_vms = self._safe_sequence(self._safe_getattr(host, "vm", None), "physical_nic_usage.host_vms")
        devices_missing = host_vms is None
        for vm in host_vms or []:
            fields = self._projected_network_fields(properties, vm)
            if fields.get("config.hardware.device") is not None:
                devices = fields["config.hardware.device"]
            else:
                config = self._safe_getattr(vm, "config", None)
                hardware = self._safe_getattr(config, "hardware", None)
                devices = self._safe_getattr(hardware, "device", None)
            devices = self._safe_sequence(devices, "physical_nic_usage.vm_network_devices")
            if devices is None:
                devices_missing = True
                continue
            for device in devices:
                backing = self._safe_getattr(device, "backing", None)
                if backing is None:
                    continue
                port = self._safe_getattr(backing, "port", None)
                if port is not None:
                    distributed.add((
                        str(self._safe_getattr(port, "switchUuid", None) or "").strip(),
                        str(self._safe_getattr(port, "portgroupKey", None) or "").strip(),
                    ))
                    continue
                ref = self._safe_getattr(backing, "network", None)
                name = self._safe_getattr(ref, "name", None) if ref else None
                name = name or self._safe_getattr(backing, "deviceName", None)
                if name:
                    standard.add(str(name).strip())
        return standard, distributed, devices_missing

    def _distributed_usage_index(self, portgroups, properties=None):
        groups = {}
        host_groups = {}
        unknown = set()
        vm_hosts = {}
        for portgroup in portgroups:
            config = self._safe_getattr(portgroup, "config", None)
            dvs = self._safe_getattr(config, "distributedVirtualSwitch", None)
            switch_uuid = str(self._safe_getattr(dvs, "uuid", "") or "").strip()
            portgroup_key = str(self._safe_getattr(portgroup, "key", "") or "").strip()
            if not switch_uuid or not portgroup_key:
                unknown.add(switch_uuid or "*")
                continue
            key = (switch_uuid, portgroup_key)
            groups[key] = portgroup
            fields = self._projected_network_fields(properties, portgroup)
            vms = fields["vm"] if "vm" in fields else self._safe_getattr(portgroup, "vm", None)
            vms = self._safe_sequence(vms, f"physical_nic_usage.distributed_portgroup_vms:{switch_uuid}:{portgroup_key}")
            if vms is None:
                unknown.add(switch_uuid)
                continue
            for vm in vms:
                vm_id = self._network_object_id(vm)
                if vm_id not in vm_hosts:
                    fields = self._projected_network_fields(properties, vm)
                    if fields.get("runtime.host") is not None:
                        vm_hosts[vm_id] = fields["runtime.host"]
                    else:
                        runtime = self._safe_getattr(vm, "runtime", None)
                        vm_hosts[vm_id] = self._safe_getattr(runtime, "host", None)
                if vm_hosts[vm_id] is not None:
                    host_groups.setdefault(self._network_object_id(vm_hosts[vm_id]), set()).add(key)
        return groups, host_groups, unknown

    def _host_portgroup_usage_context(
        self,
        host: Any,
        network: Any,
        distributed_portgroups: list[Any] | None,
    ) -> dict[str, Any]:
        standard_portgroups: dict[tuple[str, str], Any] = {}
        used_standard_portgroups: set[tuple[str, str]] = set()
        unknown_standard_switches: set[str] = set()
        dvs_portgroups: dict[tuple[str, str], Any] = {}
        used_dvs_portgroups: set[tuple[str, str]] = set()
        unknown_dvs_switches: set[str] = set()

        host_vswitches = self._safe_sequence(
            self._safe_getattr(network, "vswitch", None),
            "physical_nic_usage.vswitches",
        )
        standard_switch_names = {
            str(self._safe_getattr(item, "name", "") or "").strip()
            for item in host_vswitches or []
        }
        standard_switch_names.discard("")

        host_proxy_switches = self._safe_sequence(
            self._safe_getattr(network, "proxySwitch", None),
            "physical_nic_usage.proxy_switches",
        )
        dvs_switch_uuids = {
            str(self._safe_getattr(item, "dvsUuid", "") or "").strip()
            for item in host_proxy_switches or []
        }
        dvs_switch_uuids.discard("")

        host_portgroups = self._safe_sequence(
            self._safe_getattr(network, "portgroup", None),
            "physical_nic_usage.standard_portgroups",
        )
        if host_portgroups is None:
            unknown_standard_switches.update(standard_switch_names or {"*"})
            host_portgroups = []
        standard_names: dict[str, list[tuple[str, str]]] = {}
        for portgroup in host_portgroups:
            spec = self._safe_getattr(portgroup, "spec", None)
            name = str(
                self._safe_getattr(spec, "name", None)
                or self._safe_getattr(portgroup, "name", None)
                or ""
            ).strip()
            switch_name = str(
                self._safe_getattr(spec, "vswitchName", None)
                or self._safe_getattr(portgroup, "vswitch", None)
                or ""
            ).strip()
            if not name or not switch_name:
                unknown_standard_switches.add(switch_name or "*")
                continue
            key = (switch_name, name)
            standard_portgroups[key] = portgroup
            standard_names.setdefault(name, []).append(key)
            ports = self._safe_sequence(
                self._safe_getattr(portgroup, "port", None),
                f"physical_nic_usage.standard_portgroup_ports:{switch_name}:{name}",
            )
            for port in ports or []:
                port_type = str(self._safe_getattr(port, "type", "") or "").casefold()
                if port_type in {"host", "virtualmachine"}:
                    used_standard_portgroups.add(key)
                elif port_type == "unknown":
                    unknown_standard_switches.add(switch_name)

        def use_standard_portgroup(name: str | None) -> None:
            portgroup_name = str(name or "").strip()
            if not portgroup_name:
                return
            candidates = standard_names.get(portgroup_name, [])
            if len(candidates) == 1:
                used_standard_portgroups.add(candidates[0])
            elif len(candidates) > 1:
                unknown_standard_switches.update(key[0] for key in candidates)
            else:
                unknown_standard_switches.add("*")

        def use_distributed_portgroup(switch_uuid: Any, portgroup_key: Any) -> None:
            uuid = str(switch_uuid or "").strip()
            key = str(portgroup_key or "").strip()
            if uuid and key:
                used_dvs_portgroups.add((uuid, key))
            else:
                unknown_dvs_switches.add(uuid or "*")

        vnics = self._safe_sequence(
            self._safe_getattr(network, "vnic", None),
            "physical_nic_usage.vmkernel_adapters",
        )
        if vnics is None:
            unknown_standard_switches.update(standard_switch_names or {"*"})
            unknown_dvs_switches.update(dvs_switch_uuids or {"*"})
        else:
            for vnic in vnics:
                spec = self._safe_getattr(vnic, "spec", None)
                distributed_port = self._safe_getattr(spec, "distributedVirtualPort", None) if spec else None
                if distributed_port is not None:
                    use_distributed_portgroup(
                        self._safe_getattr(distributed_port, "switchUuid", None),
                        self._safe_getattr(distributed_port, "portgroupKey", None),
                    )
                else:
                    use_standard_portgroup(
                        self._safe_getattr(spec, "portgroup", None)
                        or self._safe_getattr(vnic, "portgroup", None)
                    )

        host_id = self._network_object_id(host)
        index = self._portgroup_usage_index
        if index is None:
            standard, distributed, devices_missing = self._host_vm_network_usage(host)
            if distributed_portgroups is None:
                unknown_dvs_switches.update(dvs_switch_uuids or {"*"})
            dvs_portgroups, memberships, unknown_groups = self._distributed_usage_index(distributed_portgroups or [])
        else:
            host_usage, dvs_portgroups, memberships, unknown_groups = index
            standard, distributed, devices_missing = host_usage[host_id]
        if devices_missing:
            unknown_standard_switches.update(standard_switch_names or {"*"})
            unknown_dvs_switches.update(dvs_switch_uuids or {"*"})
        for name in standard:
            use_standard_portgroup(name)
        for switch_uuid, portgroup_key in distributed:
            use_distributed_portgroup(switch_uuid, portgroup_key)
        used_dvs_portgroups.update(memberships.get(host_id, ()))
        unknown_dvs_switches.update(unknown_groups)

        known_dvs_keys = set(dvs_portgroups)
        for switch_uuid, portgroup_key in used_dvs_portgroups:
            if (switch_uuid, portgroup_key) not in known_dvs_keys:
                unknown_dvs_switches.add(switch_uuid)

        for switch_uuid in dvs_switch_uuids:
            if not any(key[0] == switch_uuid for key in dvs_portgroups):
                unknown_dvs_switches.add(switch_uuid)

        return {
            "standard_portgroups": standard_portgroups,
            "used_standard_portgroups": used_standard_portgroups,
            "unknown_standard_switches": unknown_standard_switches,
            "distributed_portgroups": dvs_portgroups,
            "used_distributed_portgroups": used_dvs_portgroups,
            "unknown_distributed_switches": unknown_dvs_switches,
        }

    @staticmethod
    def _same_managed_object(left: Any, right: Any) -> bool:
        if left is None or right is None:
            return False
        left_id = getattr(left, "_moId", None)
        right_id = getattr(right, "_moId", None)
        if left_id and right_id:
            return str(left_id) == str(right_id)
        return left is right

    def _effective_standard_nic_order(self, portgroup: Any, network: Any) -> Any | None:
        computed = self._safe_getattr(portgroup, "computedPolicy", None)
        computed_teaming = self._safe_getattr(computed, "nicTeaming", None) if computed else None
        computed_order = self._safe_getattr(computed_teaming, "nicOrder", None) if computed_teaming else None
        if computed_order is not None:
            return computed_order

        spec = self._safe_getattr(portgroup, "spec", None)
        policy = self._safe_getattr(spec, "policy", None) if spec else None
        teaming = self._safe_getattr(policy, "nicTeaming", None) if policy else None
        order = self._safe_getattr(teaming, "nicOrder", None) if teaming else None
        if order is not None:
            return order

        switch_name = str(
            self._safe_getattr(spec, "vswitchName", None)
            or self._safe_getattr(portgroup, "vswitch", None)
            or ""
        ).strip()
        for switch in self._safe_getattr(network, "vswitch", []) or []:
            if str(self._safe_getattr(switch, "name", "") or "").strip() != switch_name:
                continue
            switch_spec = self._safe_getattr(switch, "spec", None)
            switch_policy = self._safe_getattr(switch_spec, "policy", None) if switch_spec else None
            switch_teaming = self._safe_getattr(switch_policy, "nicTeaming", None) if switch_policy else None
            return self._safe_getattr(switch_teaming, "nicOrder", None) if switch_teaming else None
        return None

    def _effective_distributed_uplink_order(self, portgroup: Any) -> Any | None:
        config = self._safe_getattr(portgroup, "config", None)
        port_config = self._safe_getattr(config, "defaultPortConfig", None) if config else None
        policy = self._safe_getattr(port_config, "uplinkTeamingPolicy", None) if port_config else None
        inherited = self._safe_getattr(policy, "inherited", None) if policy else None
        if policy is not None and inherited is False:
            return self._safe_getattr(policy, "uplinkPortOrder", None)
        if policy is not None and inherited is None:
            return None

        dvs = self._safe_getattr(config, "distributedVirtualSwitch", None) if config else None
        dvs_config = self._safe_getattr(dvs, "config", None) if dvs else None
        dvs_port_config = self._safe_getattr(dvs_config, "defaultPortConfig", None) if dvs_config else None
        dvs_policy = self._safe_getattr(dvs_port_config, "uplinkTeamingPolicy", None) if dvs_port_config else None
        return self._safe_getattr(dvs_policy, "uplinkPortOrder", None) if dvs_policy else None

    @staticmethod
    def _standard_nic_role(device: str, nic_order: Any | None) -> str | None:
        if nic_order is None:
            return None
        active = getattr(nic_order, "activeNic", None)
        standby = getattr(nic_order, "standbyNic", None)
        if active is None and standby is None:
            return None
        active_names = {str(item) for item in (active or [])}
        standby_names = {str(item) for item in (standby or [])}
        if device in active_names and device in standby_names:
            return None
        if device in active_names:
            return "active"
        if device in standby_names:
            return "standby"
        return "unused"

    @staticmethod
    def _distributed_uplink_role(uplink_name: str, uplink_order: Any | None) -> str | None:
        if uplink_order is None:
            return None
        active = getattr(uplink_order, "activeUplinkPort", None)
        standby = getattr(uplink_order, "standbyUplinkPort", None)
        if active is None and standby is None:
            return None
        active_names = {str(item) for item in (active or [])}
        standby_names = {str(item) for item in (standby or [])}
        if uplink_name in active_names and uplink_name in standby_names:
            return None
        if uplink_name in active_names:
            return "active"
        if uplink_name in standby_names:
            return "standby"
        return "unused"

    @staticmethod
    def _dedupe_portgroup_usage(values: list[dict[str, str]]) -> list[dict[str, str]]:
        output: list[dict[str, str]] = []
        seen: set[tuple[str, str, str]] = set()
        for item in values:
            key = (item.get("switch", ""), item.get("portgroup", ""), item.get("role", ""))
            if key in seen:
                continue
            seen.add(key)
            output.append(item)
        return output

    @staticmethod
    def _pnic_speed_mb(value: Any) -> int | None:
        if value in (None, ""):
            return None
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None

    def _physical_nic_issue_counts(self, host: Any) -> tuple[int | None, int | None]:
        return self._physical_nic_issue_counts_from_details(self._physical_nic_details(host))

    @staticmethod
    def _physical_nic_issue_counts_from_details(
        details: list[dict[str, Any]] | None,
    ) -> tuple[int | None, int | None]:
        if details is None:
            return None, None
        uplinks = [item for item in details if item.get("is_in_use") is True]
        if not uplinks:
            return 0, 0
        if any(item.get("assessment") == "speed_unknown" for item in uplinks):
            return sum(item.get("assessment") == "down" for item in uplinks), None
        down = sum(item.get("assessment") == "down" for item in uplinks)
        degraded = sum(bool(item.get("issue_codes") and "link_down" not in item["issue_codes"]) for item in uplinks)
        return down, degraded

    @staticmethod
    def _physical_nic_issue_detail_from_details(details: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        output: list[dict[str, Any]] = []
        for item in details or []:
            if item.get("is_in_use") is not True:
                continue
            issue_codes = item.get("issue_codes") or []
            if not issue_codes:
                continue
            output.append(
                {
                    **item,
                    "status": "down" if "link_down" in issue_codes else "degraded",
                    "speed_mb": item.get("actual_speed_mb"),
                }
            )
        return output

    def _physical_nic_issue_detail(self, host: Any) -> list[dict[str, Any]]:
        return self._physical_nic_issue_detail_from_details(self._physical_nic_details(host))

    def _physical_nic_switch_bindings(self, network: Any) -> dict[str, list[dict[str, str]]]:
        bindings: dict[str, list[dict[str, str]]] = {}
        for switch in self._safe_getattr(network, "vswitch", []) or []:
            switch_name = str(self._safe_getattr(switch, "name", None) or "vSwitch")
            for pnic_key in self._safe_getattr(switch, "pnic", []) or []:
                device = self._pnic_name_from_key(pnic_key)
                if device:
                    self._append_pnic_switch_binding(
                        bindings,
                        device,
                        {"type": "standard", "name": switch_name, "uplink_name": device},
                    )

        for switch in self._safe_getattr(network, "proxySwitch", []) or []:
            switch_name = str(
                self._safe_getattr(switch, "dvsName", None)
                or self._safe_getattr(switch, "dvsUuid", None)
                or self._safe_getattr(switch, "key", None)
                or "vDS"
            )
            switch_uuid = str(self._safe_getattr(switch, "dvsUuid", "") or "").strip()
            uplink_names = {
                str(self._safe_getattr(item, "key", "") or ""): str(self._safe_getattr(item, "value", "") or "")
                for item in self._safe_getattr(switch, "uplinkPort", []) or []
                if self._safe_getattr(item, "key", None) and self._safe_getattr(item, "value", None)
            }
            spec = self._safe_getattr(switch, "spec", None)
            backing = self._safe_getattr(spec, "backing", None) if spec else None
            pnic_specs = self._safe_getattr(backing, "pnicSpec", []) if backing else []
            spec_by_device: dict[str, list[tuple[str, str]]] = {}
            for pnic_spec in pnic_specs or []:
                device = str(self._safe_getattr(pnic_spec, "pnicDevice", "") or "").strip()
                uplink_key = str(self._safe_getattr(pnic_spec, "uplinkPortKey", "") or "").strip()
                if device:
                    spec_by_device.setdefault(device, []).append((uplink_key, uplink_names.get(uplink_key, "")))
            devices = {
                device
                for item in self._safe_getattr(switch, "pnic", []) or []
                if (device := self._pnic_name_from_key(item))
            }
            devices.update(spec_by_device)
            for device in sorted(devices):
                mappings = spec_by_device.get(device) or [("", "")]
                for uplink_key, uplink_name in mappings:
                    self._append_pnic_switch_binding(
                        bindings,
                        device,
                        {
                            "type": "distributed",
                            "name": switch_name,
                            "uuid": switch_uuid,
                            "uplink_key": uplink_key,
                            "uplink_name": uplink_name,
                        },
                    )

        for switch in self._safe_getattr(network, "opaqueSwitch", []) or []:
            switch_name = str(
                self._safe_getattr(switch, "name", None)
                or self._safe_getattr(switch, "key", None)
                or "OpaqueSwitch"
            )
            for pnic_key in self._safe_getattr(switch, "pnic", []) or []:
                device = self._pnic_name_from_key(pnic_key)
                if device:
                    self._append_pnic_switch_binding(
                        bindings,
                        device,
                        {"type": "opaque", "name": switch_name},
                    )
        return bindings

    @staticmethod
    def _append_pnic_switch_binding(
        bindings: dict[str, list[dict[str, str]]],
        device: str,
        binding: dict[str, str],
    ) -> None:
        rows = bindings.setdefault(device, [])
        if binding not in rows:
            rows.append(binding)

    def _reset_host_certificate_probe(self) -> None:
        self._host_certificate_budget = 15.0
        self._host_certificate_failures = 0
        self._host_certificate_skipped = 0
        self._host_certificate_stop = None

    def _host_certificate_info(self, host: Any) -> dict[str, Any]:
        config = getattr(host, "config", None)
        summary = getattr(host, "summary", None)
        summary_config = getattr(summary, "config", None)
        thumbprint = self._first_attr(summary_config, ["sslThumbprint"]) or self._first_attr(config, ["sslThumbprint"])
        certificate = getattr(config, "certificate", None)
        parsed = self._host_pem_certificate(certificate)
        if parsed is not None:
            return {**parsed, "probe_method": "vCenter 主机配置", "probe_status": "已从 config.certificate 采集证书到期时间"}

        try:
            manager = getattr(getattr(host, "configManager", None), "certificateManager", None)
            managed_info = getattr(manager, "certificateInfo", None)
        except Exception:  # noqa: BLE001 - the property can require a separate privilege.
            managed_info = None
        candidates = (
            ("configManager.certificateManager.certificateInfo", managed_info),
            ("config.certificate", certificate),
            ("config.certificateInfo", getattr(config, "certificateInfo", None)),
            ("summary.config.certificate", getattr(summary_config, "certificate", None)),
            ("summary.config.certificateInfo", getattr(summary_config, "certificateInfo", None)),
        )
        for source, candidate in candidates:
            not_after = self._parse_datetime(self._first_attr(candidate, ["notAfter", "not_after", "validTo", "expirationDate"]))
            if not_after is None:
                continue
            not_after = not_after.astimezone(UTC) if not_after.tzinfo else not_after.replace(tzinfo=UTC)
            subject = self._first_attr(candidate, ["subject", "subjectName", "issuedTo"])
            issuer = self._first_attr(candidate, ["issuer", "issuerName", "issuedBy"])
            return {
                "days_remaining": (not_after - datetime.now(UTC)).days,
                "not_after": not_after.strftime("%Y-%m-%d"),
                "subject": str(subject) if subject else None,
                "issuer": str(issuer) if issuer else None,
                "fingerprint": str(thumbprint or ""),
                "probe_method": "vCenter 主机配置",
                "probe_status": f"已从 {source} 采集证书到期时间",
            }

        endpoint = self._host_certificate_endpoint(host)
        if endpoint and self._host_certificate_stop is None:
            started = monotonic()
            try:
                tls_info = self._tls_certificate_info(
                    endpoint, timeout=min(5.0, self._host_certificate_budget), deadline=started + self._host_certificate_budget,
                )
            finally:
                self._host_certificate_budget -= monotonic() - started
            tls_info["probe_method"] = "直连 ESXi 探测"
            if tls_info.get("days_remaining") is None:
                self._host_certificate_failures += 1
                tls_info["fingerprint"] = tls_info.get("fingerprint") or str(thumbprint or "")
            else:
                self._host_certificate_failures = 0
            if self._host_certificate_failures >= 3:
                self._host_certificate_stop = "consecutive_failures"
            elif self._host_certificate_budget <= 0:
                self._host_certificate_stop = "time_budget"
            return tls_info
        if endpoint and self._host_certificate_stop is not None:
            self._host_certificate_skipped += 1
            status = "直连探测已达到停止条件，主机证书资料不足"
        else:
            status = "当前 vCenter 未返回证书到期时间，主机管理地址资料不足"
        return {
            "days_remaining": None, "not_after": None, "subject": None, "issuer": None,
            "fingerprint": str(thumbprint or ""), "probe_method": None, "probe_status": status,
        }

    def _host_pem_certificate(self, value: Any) -> dict[str, Any] | None:
        if not isinstance(value, (bytes, bytearray, list, tuple, str)):
            return None
        try:
            pem = value if isinstance(value, str) else bytes(value).decode("ascii")
            match = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----", pem)
            if match is None:
                return None
            der = ssl.PEM_cert_to_DER_cert(match.group())
            return self._certificate_details(self._decode_der_certificate(der), der)
        except (ValueError, TypeError, OSError):
            return None

    def _first_attr(self, obj: Any, names: list[str]) -> Any:
        if obj is None:
            return None
        for name in names:
            value = getattr(obj, name, None)
            if value is not None:
                return value
        return None

    def _host_certificate_endpoint(self, host: Any) -> str | None:
        for candidate in (
            getattr(host, "name", None),
            self._first_attr(getattr(host, "summary", None), ["managementServerIp"]),
        ):
            endpoint = self._normalize_host_endpoint(candidate)
            if endpoint:
                return endpoint
        network = getattr(getattr(host, "config", None), "network", None)
        for vnic in getattr(network, "vnic", []) or []:
            spec = getattr(vnic, "spec", None)
            ip = getattr(spec, "ip", None) if spec else None
            endpoint = self._normalize_host_endpoint(getattr(ip, "ipAddress", None))
            if endpoint:
                return endpoint
        return None

    def _normalize_host_endpoint(self, value: Any) -> str | None:
        if not value:
            return None
        text = str(value).strip()
        if not text or text.lower() in {"unknown", "localhost"}:
            return None
        if "/" in text:
            text = text.split("/", 1)[0]
        if ":" in text and text.count(":") == 1:
            host_part, port_part = text.rsplit(":", 1)
            if port_part.isdigit():
                text = host_part
        return text.strip("[]") or None

    def _tls_certificate_info(self, endpoint: str, port: int = 443, timeout: float = 5.0,
                              *, target_label: str = 'ESXi', deadline: float | None = None) -> dict[str, Any]:
        server_hostname = endpoint if not self._looks_like_ip_address(endpoint) else None
        ssl_context = tls_policy.create_ssl_context()
        try:
            if deadline is None:
                sock = socket.create_connection((endpoint, port), timeout=timeout)
            else:
                deadline = min(deadline, monotonic() + timeout)
                sock = self._connect_certificate_endpoint(endpoint, port, deadline)
            with sock:
                remaining = timeout if deadline is None else deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError("证书探测已到总时限")
                sock.settimeout(remaining)
                with ssl_context.wrap_socket(sock, server_hostname=server_hostname) as tls:
                    der_cert = tls.getpeercert(binary_form=True)
            if not der_cert:
                return self._host_certificate_unavailable(endpoint, "TLS 握手成功但未返回服务端证书", target_label=target_label)
            decoded = self._certificate_details(self._decode_der_certificate(der_cert), der_cert)
            if decoded is None:
                return self._host_certificate_unavailable(endpoint, "TLS 证书未包含可解析的到期时间", target_label=target_label)
            return {
                **decoded,
                "probe_method": f"{target_label} {port} TLS 证书探测",
                "probe_status": f"已通过 {target_label} {port} TLS 证书探测采集到期时间（{endpoint}）",
            }
        except Exception as exc:  # noqa: BLE001 - collection should continue and rule becomes unavailable
            return self._host_certificate_unavailable(endpoint, f"无法连接 {target_label} {port} 获取证书：{exc}", target_label=target_label)

    def _connect_certificate_endpoint(self, endpoint, port, deadline):
        from queue import Empty, SimpleQueue
        from threading import Thread

        if self._looks_like_ip_address(endpoint):
            addresses = socket.getaddrinfo(endpoint, port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)
        else:
            # The synchronous system resolver has no socket timeout.
            resolved = SimpleQueue()

            def resolve():
                try:
                    resolved.put(socket.getaddrinfo(endpoint, port, type=socket.SOCK_STREAM))
                except Exception as exc:  # noqa: BLE001 - pass resolver failures back to the caller
                    resolved.put(exc)

            Thread(target=resolve, daemon=True, name="esxi-certificate-resolver").start()
            try:
                addresses = resolved.get(timeout=max(0.0, deadline - monotonic()))
            except Empty as exc:
                raise TimeoutError("主机名解析已到证书探测时限") from exc
            if isinstance(addresses, Exception):
                raise addresses
        failure = OSError("主机管理地址无法连接")
        for family, kind, protocol, _, address in addresses:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("证书探测已到总时限")
            sock = socket.socket(family, kind, protocol)
            try:
                sock.settimeout(remaining)
                sock.connect(address)
            except OSError as exc:
                failure = exc
                sock.close()
            else:
                return sock
        raise failure

    def _certificate_details(self, decoded: dict[str, Any], der_cert: bytes) -> dict[str, Any] | None:
        not_after = self._parse_datetime(decoded.get("notAfter"))
        if not_after is None:
            return None
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)
        not_before = self._parse_datetime(decoded.get("notBefore"))
        if not_before and not_before.tzinfo is None:
            not_before = not_before.replace(tzinfo=UTC)
        fingerprint = ":".join(re.findall("..", hashlib.sha256(der_cert).hexdigest().upper()))
        return {
            "days_remaining": (not_after.astimezone(UTC) - datetime.now(UTC)).days,
            "not_after": not_after.astimezone(UTC).strftime("%Y-%m-%d"),
            "not_before": not_before.astimezone(UTC).strftime("%Y-%m-%d") if not_before else "",
            "subject": self._certificate_name(decoded.get("subject")),
            "issuer": self._certificate_name(decoded.get("issuer")),
            "san": self._certificate_san(decoded),
            "fingerprint": fingerprint,
        }

    def _host_certificate_unavailable(self, endpoint: str, reason: str, *, target_label: str = 'ESXi') -> dict[str, Any]:
        return {
            "days_remaining": None,
            "not_after": None,
            "not_before": None,
            "subject": None,
            "issuer": None,
            "san": [],
            "fingerprint": "",
            "probe_method": f"{target_label} 443 TLS 证书探测" if target_label == 'ESXi' else f"{target_label} TLS 证书探测",
            "probe_status": f"{reason}；主机：{endpoint}",
        }

    def _decode_der_certificate(self, der_cert: bytes) -> dict[str, Any]:
        pem = ssl.DER_cert_to_PEM_cert(der_cert)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as cert_file:
            cert_file.write(pem)
            cert_path = Path(cert_file.name)
        try:
            return ssl._ssl._test_decode_cert(str(cert_path))  # noqa: SLF001 - stdlib has no public DER parser
        finally:
            cert_path.unlink(missing_ok=True)

    def _certificate_name(self, value: Any) -> str:
        if not value:
            return ""
        parts: list[str] = []
        for group in value:
            for key, item_value in group:
                parts.append(f"{key}={item_value}")
        return ", ".join(parts)

    def _certificate_san(self, decoded: dict[str, Any]) -> list[str]:
        return [f"{kind}:{value}" for kind, value in decoded.get("subjectAltName", []) or []]

    def _looks_like_ip_address(self, value: str) -> bool:
        return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value) or ":" in value)

    def _affected_switches_for_uplinks(self, host: Any, affected_devices: list[str]) -> list[str]:
        network = getattr(getattr(host, "config", None), "network", None)
        if network is None:
            return []
        issue_devices = set(affected_devices)
        if not issue_devices:
            return []
        bindings = self._physical_nic_switch_bindings(network)
        return sorted({
            binding["name"]
            for device in issue_devices
            for binding in bindings.get(device, [])
        })

    def _used_physical_nic_names(self, network: Any) -> set[str]:
        return set(self._physical_nic_switch_bindings(network))

    def _pnic_name_from_key(self, value: Any) -> str | None:
        if not value:
            return None
        device = self._safe_getattr(value, "device", None)
        if device:
            return str(device).strip()
        key = self._safe_getattr(value, "key", None)
        text = str(key or value)
        return text.rsplit("-", 1)[-1] if "-" in text else text

    @staticmethod
    def _storage_lun_paths(lun):
        paths = maintenance_sdk.sequence(maintenance_sdk.field(lun, "path"))
        if not paths:
            return None
        states = [str(maintenance_sdk.field(path, "state") or maintenance_sdk.field(path, "pathState") or "").casefold()
                  for path in paths]
        bad = {"dead", "disabled", "error", "off"}
        usable = {"active", "standby"}
        available = sum(state in usable for state in states)
        complete = all(state in bad | usable for state in states)
        failed = []
        for path, state in zip(paths, states, strict=True):
            if state in bad:
                failed.append({
                    "adapter": str(maintenance_sdk.field(path, "adapter") or ""),
                    "lun": str(maintenance_sdk.field(lun, "id") or ""),
                    "target": str(maintenance_sdk.field(path, "target") or ""),
                    "state": state,
                    "available_paths": available,
                    "all_paths_down": complete and available == 0,
                    "path_state_complete": complete,
                })
        return {"active": states.count("active"), "available": available, "total": len(paths),
                "complete": complete, "issues": failed}

    @staticmethod
    def _host_storage_luns(host):
        storage = maintenance_sdk.field(maintenance_sdk.field(host, "config"), "storageDevice")
        return maintenance_sdk.sequence(maintenance_sdk.field(maintenance_sdk.field(storage, "multipathInfo"), "lun"))

    def _storage_path_dead_detail(self, host: Any) -> list[dict[str, Any]] | None:
        luns = self._host_storage_luns(host)
        if luns is None:
            return None
        detail = []
        checked = not luns
        for lun in luns:
            paths = self._storage_lun_paths(lun)
            if paths is not None:
                detail.extend(paths["issues"])
                checked |= paths["complete"] or paths["available"] > 0
        return detail if detail or checked else None

    def _datastore_path_state_counts(self, datastore: Any) -> dict[str, Any] | None:
        disk_names = self._datastore_extent_disk_names(datastore)
        host_mounts = self._datastore_mounts(datastore)
        if not disk_names or host_mounts is None:
            return None
        active_count = 0
        total_count = 0
        issue_detail = []
        checked = False
        complete = True
        for mount in host_mounts:
            if maintenance_sdk.field(maintenance_sdk.field(mount, "mountInfo"), "mounted") is False:
                continue
            host = maintenance_sdk.field(mount, "key")
            storage = maintenance_sdk.field(maintenance_sdk.field(host, "config"), "storageDevice")
            scsi_luns = maintenance_sdk.sequence(maintenance_sdk.field(storage, "scsiLun")) or ()
            canonical = {
                reference: maintenance_sdk.field(disk, "canonicalName")
                for disk in scsi_luns
                for reference in (maintenance_sdk.field(disk, "key"), maintenance_sdk.field(disk, "uuid"))
                if reference
            }
            luns = self._host_storage_luns(host)
            matching = []
            for lun in luns or ():
                lun_id = maintenance_sdk.field(lun, "id")
                reference = maintenance_sdk.field(lun, "lun")
                disk_name = canonical.get(reference) or canonical.get(lun_id) or lun_id
                if disk_name in disk_names:
                    matching.append(lun)
            if not matching:
                complete = False
            for lun in matching:
                paths = self._storage_lun_paths(lun)
                if paths is None:
                    complete = False
                    continue
                checked |= paths["complete"] or paths["available"] > 0 or bool(paths["issues"])
                complete &= paths["complete"]
                active_count += paths["active"]
                total_count += paths["total"]
                issue_detail.extend({"host": maintenance_sdk.name(host), **row} for row in paths["issues"])
        if not checked:
            return None
        return {
            "active_count": active_count if complete or active_count >= 2 else None,
            "total_count": total_count,
            "issue_count": len(issue_detail),
            "issue_detail": issue_detail,
            "all_paths_down": any(row["all_paths_down"] for row in issue_detail),
        }

    def _datastore_extent_disk_names(self, datastore: Any) -> set[str]:
        info = getattr(datastore, "info", None)
        vmfs = getattr(info, "vmfs", None) if info else None
        names: set[str] = set()
        for extent in getattr(vmfs, "extent", []) or []:
            disk_name = getattr(extent, "diskName", None)
            if disk_name:
                names.add(str(disk_name))
        return names

    def _datastore_latency(
        self, datastore: Any, summary: Any, mounts: list[Any] | None, perf: "_PerformanceSampler | None",
    ) -> dict[str, Any]:
        if perf is None or not mounts or str(getattr(summary, "type", "") or "").casefold() == "vsan":
            return {}
        info = self._safe_getattr(datastore, "info", context="datastore.latency.info")
        vmfs = getattr(info, "vmfs", None)
        instance = getattr(vmfs, "uuid", None) or self._datastore_instance_from_path(getattr(info, "url", None))
        instance = instance or self._datastore_instance_from_path(getattr(summary, "url", None))
        candidates: list[tuple[float, str, str]] = []
        seen: set[str] = set()
        unread_hosts = disconnected_hosts = 0
        for mount in mounts:
            mount_info = self._safe_getattr(mount, "mountInfo", context="datastore.host.mountInfo")
            if getattr(mount_info, "mounted", None) is False:
                continue
            host = self._safe_getattr(mount, "key", context="datastore.host.key")
            key = str(getattr(host, "_moId", "") or "")
            if not key:
                unread_hosts += 1
                continue
            if key in seen:
                continue
            seen.add(key)
            state = self._host_connection_state(host)
            if state is None:
                unread_hosts += 1
                continue
            if state != "connected":
                disconnected_hosts += 1
                continue
            host_instance = instance or self._datastore_instance_from_path(getattr(mount_info, "path", None))
            metric = self._safe_call(perf.datastore_latency, host, str(host_instance), context="datastore.host.latency") if host_instance else None
            if metric is None:
                unread_hosts += 1
                continue
            value, operation = metric
            candidates.append((value, self._entity_name(host), operation))
        result = {"latency_unread_host_count": unread_hosts, "latency_disconnected_host_count": disconnected_hosts}
        if disconnected_hosts and not (candidates or unread_hosts):
            result["latency_all_hosts_disconnected"] = True
        if candidates:
            value, host, operation = max(candidates, key=lambda item: item[0])
            result.update(latency_avg_ms=value, latency_host_name=host, latency_operation=operation)
        return result

    @staticmethod
    def _datastore_instance_from_path(value: Any) -> str | None:
        if not value:
            return None
        try:
            path = urllib.parse.unquote(urllib.parse.urlsplit(str(value)).path).rstrip("/")
        except ValueError:
            return None
        prefix = "/vmfs/volumes/"
        if not path.startswith(prefix):
            return None
        volume = path[len(prefix):]
        # A volume name can be a human-readable alias. Only identifiers are valid here.
        pattern = r"(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{8}|[0-9a-f]{8}(?:-[0-9a-f]+){2,4}|(?:vsan|vvol):[0-9a-f-]{16,})"
        return volume if re.fullmatch(pattern, volume, re.IGNORECASE) else None

    def _datastore_mounts(self, datastore: Any) -> list[Any] | None:
        mounts = self._safe_getattr(datastore, "host", context="datastore.host")
        return self._safe_sequence(mounts, context="datastore.host")

    def _datastore_multipath_applicable(self, datastore_type: str, attached_host_count: int | None) -> bool | None:
        if not datastore_type or attached_host_count is None:
            return None
        return datastore_type.casefold() == "vmfs" and attached_host_count > 1

    def _thin_overcommit_ratio(self, capacity: int | None, free: int | None, uncommitted: Any) -> float | None:
        if not capacity or free is None or uncommitted is None:
            return None
        provisioned = (capacity - free) + int(uncommitted or 0)
        return round((provisioned / capacity) * 100, 2)

    def _datastore_filesystem(self, datastore: Any) -> tuple[str | None, str | None]:
        info = getattr(datastore, "info", None)
        summary = getattr(datastore, "summary", None)
        datastore_type = getattr(summary, "type", None) if summary else None
        vmfs = getattr(info, "vmfs", None) if info else None
        if vmfs is not None:
            version = getattr(vmfs, "version", None) or getattr(vmfs, "majorVersion", None)
            return "VMFS", str(version) if version is not None else None
        return str(datastore_type) if datastore_type else None, None

    def _datastore_filesystem_legacy(self, filesystem_type: str | None, filesystem_version: str | None) -> bool | None:
        if not filesystem_type:
            return None
        if filesystem_type != "VMFS":
            return False
        if filesystem_version is None:
            return None
        match = re.search(r"\d+", str(filesystem_version))
        if not match:
            return None
        return int(match.group(0)) < 6

    def _vmkernel_mtu_values(self, host: Any) -> list[int] | None:
        network = getattr(getattr(host, "config", None), "network", None)
        vnics = getattr(network, "vnic", None)
        if vnics is None:
            return None
        values: list[int] = []
        for vnic in vnics:
            mtu = getattr(getattr(vnic, "spec", None), "mtu", None)
            if mtu is None:
                return None
            values.append(int(mtu))
        return values

    def _vmotion_vmk_count(self, host: Any) -> int | None:
        host_name = str(self._safe_getattr(host, "name", self._safe_getattr(host, "_moId", "unknown")))
        config = self._safe_getattr(host, "config", None, f"host[{host_name}].config.vmotion")
        manager = self._safe_getattr(config, "virtualNicManagerInfo", None, f"host[{host_name}].virtualNicManagerInfo")
        net_configs = self._safe_getattr(manager, "netConfig", None, f"host[{host_name}].virtualNicManagerInfo.netConfig") if manager else None
        if net_configs is None:
            return None
        for net_config in net_configs or []:
            if str(self._safe_getattr(net_config, "nicType", "")).lower() == "vmotion":
                selected = self._safe_sequence(self._safe_getattr(net_config, "selectedVnic", None), f"host[{host_name}].vmotion.selectedVnic")
                return len(selected) if selected is not None else None
        return 0

    def _vmkernel_adapters(
        self,
        host: Any,
        distributed_portgroup_index: dict[tuple[str, str], dict[str, str]] | None = None,
    ) -> list[dict[str, Any]] | None:
        network = getattr(getattr(host, "config", None), "network", None)
        if network is None:
            return None
        adapters: list[dict[str, Any]] = []
        for vnic in getattr(network, "vnic", []) or []:
            spec = getattr(vnic, "spec", None)
            network_label, switch = self._vmkernel_network_location(
                network,
                vnic,
                distributed_portgroup_index or {},
            )
            adapters.append(
                {
                    "device": str(getattr(vnic, "device", "") or ""),
                    "portgroup": network_label,
                    "network_label": network_label,
                    "switch": switch,
                    "mtu": getattr(spec, "mtu", None),
                    "ip_address": getattr(getattr(spec, "ip", None), "ipAddress", None),
                    "subnet_mask": getattr(getattr(spec, "ip", None), "subnetMask", None),
                }
            )
        return adapters

    def _vmkernel_network_location(
        self,
        network: Any,
        vnic: Any,
        distributed_portgroup_index: dict[tuple[str, str], dict[str, str]],
    ) -> tuple[str, str]:
        spec = self._safe_getattr(vnic, "spec")
        distributed_port = self._safe_getattr(spec, "distributedVirtualPort") if spec else None
        if distributed_port is not None:
            switch_uuid = str(self._safe_getattr(distributed_port, "switchUuid", "") or "").strip()
            portgroup_key = str(self._safe_getattr(distributed_port, "portgroupKey", "") or "").strip()
            mapping = distributed_portgroup_index.get((switch_uuid, portgroup_key), {})
            proxy_switch_name = next(
                (
                    str(self._safe_getattr(proxy_switch, "dvsName", "") or "").strip()
                    for proxy_switch in (self._safe_getattr(network, "proxySwitch", []) or [])
                    if str(self._safe_getattr(proxy_switch, "dvsUuid", "") or "").strip() == switch_uuid
                ),
                "",
            )
            return (
                mapping.get("network_label") or "未解析",
                proxy_switch_name or mapping.get("switch") or "未解析",
            )

        portgroup_name = str(self._safe_getattr(spec, "portgroup", "") or "").strip() if spec else ""
        if not portgroup_name:
            return "未记录", "未记录"
        switch_name = ""
        for portgroup in self._safe_getattr(network, "portgroup", []) or []:
            portgroup_spec = self._safe_getattr(portgroup, "spec")
            if str(self._safe_getattr(portgroup_spec, "name", "") or "").strip() == portgroup_name:
                switch_name = str(self._safe_getattr(portgroup_spec, "vswitchName", "") or "").strip()
                break
        return portgroup_name, switch_name or "未记录"

    def _vsan_vmk_adapters(
        self,
        host: Any,
        distributed_portgroup_index: dict[tuple[str, str], dict[str, str]] | None = None,
    ) -> list[dict[str, Any]] | None:
        """Return only VMkernel adapters selected for the vSAN traffic type."""

        manager = getattr(getattr(host, "config", None), "virtualNicManagerInfo", None)
        net_configs = getattr(manager, "netConfig", None) if manager else None
        network = getattr(getattr(host, "config", None), "network", None)
        if net_configs is None or network is None:
            return None
        selected_devices: set[str] = set()
        vnic_by_reference: dict[str, Any] = {}
        for vnic in getattr(network, "vnic", []) or []:
            for reference in (
                getattr(vnic, "device", None),
                getattr(vnic, "key", None),
                getattr(vnic, "_moId", None),
                str(vnic),
            ):
                if reference:
                    text = str(reference)
                    vnic_by_reference[text] = vnic
                    vnic_by_reference[text.removeprefix("vsan.")] = vnic
        for net_config in net_configs or []:
            if str(getattr(net_config, "nicType", "")).lower() != "vsan":
                continue
            for selected in getattr(net_config, "selectedVnic", []) or []:
                device = getattr(selected, "device", None) or str(selected)
                if device:
                    selected_devices.add(str(device))
        result: list[dict[str, Any]] = []
        host_name = self._entity_name(host)
        for reference in sorted(selected_devices):
            vnic = vnic_by_reference.get(reference) or vnic_by_reference.get(reference.removeprefix("vsan."))
            if vnic is None:
                continue
            device = str(getattr(vnic, "device", "") or "")
            spec = getattr(vnic, "spec", None)
            ip = getattr(spec, "ip", None) if spec else None
            network_label, switch = self._vmkernel_network_location(
                network,
                vnic,
                distributed_portgroup_index or {},
            )
            result.append({
                "host_name": host_name,
                "device": device,
                "ip_address": getattr(ip, "ipAddress", None),
                "subnet_mask": getattr(ip, "subnetMask", None),
                "portgroup": network_label,
                "network_label": network_label,
                "switch": switch,
                "mtu": getattr(spec, "mtu", None) if spec else None,
            })
        return result

    def _management_uplink_count(self, host: Any) -> int | None:
        manager = getattr(getattr(host, "config", None), "virtualNicManagerInfo", None)
        network = getattr(getattr(host, "config", None), "network", None)
        net_configs = getattr(manager, "netConfig", None) if manager else None
        if net_configs is None or network is None:
            return None
        management_devices: set[str] = set()
        for net_config in net_configs or []:
            if str(getattr(net_config, "nicType", "")).lower() != "management":
                continue
            for selected in getattr(net_config, "selectedVnic", []) or []:
                device = getattr(selected, "device", None) or str(selected)
                if device:
                    management_devices.add(str(device))
        if not management_devices:
            return 0

        uplink_counts: list[int] = []
        for vnic in getattr(network, "vnic", []) or []:
            if getattr(vnic, "device", None) not in management_devices:
                continue
            count = self._uplink_count_for_vmk(network, vnic)
            if count is None:
                return None
            uplink_counts.append(count)
        if not uplink_counts:
            return None
        return max(uplink_counts)

    def _uplink_count_for_vmk(self, network: Any, vnic: Any) -> int | None:
        spec = getattr(vnic, "spec", None)
        portgroup = getattr(spec, "portgroup", None)
        if portgroup:
            for group in getattr(network, "portgroup", []) or []:
                group_spec = getattr(group, "spec", None)
                if getattr(group_spec, "name", None) != portgroup:
                    continue
                active = self._active_nics_from_policy(getattr(group, "computedPolicy", None))
                if active is not None:
                    return len(active)
                switch_name = getattr(group_spec, "vswitchName", None)
                for vswitch in getattr(network, "vswitch", []) or []:
                    if getattr(vswitch, "name", None) == switch_name:
                        pnics = getattr(vswitch, "pnic", None)
                        return None if pnics is None else len(pnics)
        distributed_port = getattr(spec, "distributedVirtualPort", None)
        switch_uuid = getattr(distributed_port, "switchUuid", None) if distributed_port else None
        if switch_uuid:
            for proxy_switch in getattr(network, "proxySwitch", []) or []:
                if getattr(proxy_switch, "dvsUuid", None) == switch_uuid:
                    pnics = getattr(proxy_switch, "pnic", None)
                    return None if pnics is None else len(pnics)
        return None

    def _active_nics_from_policy(self, policy: Any) -> list[str] | None:
        teaming = getattr(policy, "nicTeaming", None) if policy else None
        nic_order = getattr(teaming, "nicOrder", None) if teaming else None
        active = getattr(nic_order, "activeNic", None) if nic_order else None
        if active is None:
            return None
        return list(active or [])

    def _portgroup_security_issues(
        self,
        host: Any,
        distributed_portgroup_security_issues: dict[str, list[dict[str, Any]]] | None = None,
    ) -> list[dict[str, Any]] | None:
        network = getattr(getattr(host, "config", None), "network", None)
        issues: list[dict[str, Any]] = []
        if network is not None:
            for portgroup in getattr(network, "portgroup", []) or []:
                spec = getattr(portgroup, "spec", None)
                switch_name = str(getattr(spec, "vswitchName", "") or "")
                portgroup_name = str(getattr(spec, "name", getattr(portgroup, "key", "portgroup")) or "")
                policy = getattr(portgroup, "computedPolicy", None) or getattr(spec, "policy", None)
                for issue in self._security_policy_issues(policy, switch_name, portgroup_name):
                    issues.append(issue)
            for vswitch in getattr(network, "vswitch", []) or []:
                switch_name = str(getattr(vswitch, "name", "vSwitch") or "vSwitch")
                spec = getattr(vswitch, "spec", None)
                for issue in self._security_policy_issues(getattr(spec, "policy", None), switch_name, switch_name, scope="vSwitch"):
                    issues.append(issue)
        if distributed_portgroup_security_issues:
            for host_key in self._host_match_keys(host):
                for issue in distributed_portgroup_security_issues.get(host_key, []):
                    if issue not in issues:
                        issues.append(dict(issue))
        if network is None and not issues:
            return None
        return issues

    def _distributed_portgroup_security_by_host(self, portgroups: list[Any]) -> dict[str, list[dict[str, Any]]]:
        issues_by_host: dict[str, list[dict[str, Any]]] = {}
        for portgroup in portgroups:
            config = getattr(portgroup, "config", None)
            portgroup_name = str(
                getattr(config, "name", None)
                or getattr(portgroup, "name", None)
                or getattr(portgroup, "key", None)
                or "distributed portgroup"
            )
            dvs = getattr(config, "distributedVirtualSwitch", None) or getattr(portgroup, "distributedVirtualSwitch", None)
            switch_name = self._entity_name(dvs) or "vDS"
            port_config = getattr(config, "defaultPortConfig", None)
            portgroup_policy = getattr(port_config, "securityPolicy", None)
            dvs_port_config = getattr(getattr(dvs, "config", None), "defaultPortConfig", None) if dvs else None
            dvs_policy = getattr(dvs_port_config, "securityPolicy", None)
            issues = self._security_policy_issues(
                portgroup_policy,
                switch_name,
                portgroup_name,
                scope="distributed_portgroup",
                fallback_policy=dvs_policy,
            )
            if not issues:
                continue
            for host in self._distributed_portgroup_hosts(portgroup, dvs):
                for host_key in self._host_match_keys(host):
                    bucket = issues_by_host.setdefault(host_key, [])
                    for issue in issues:
                        if issue not in bucket:
                            bucket.append(dict(issue))
        return issues_by_host

    def _distributed_portgroup_hosts(self, portgroup: Any, dvs: Any) -> list[Any]:
        candidates: list[Any] = []
        for source in (getattr(portgroup, "host", None), getattr(getattr(portgroup, "config", None), "host", None)):
            candidates.extend(list(source or []))
        dvs_config = getattr(dvs, "config", None) if dvs else None
        for source in (getattr(dvs_config, "host", None), getattr(dvs, "host", None) if dvs else None):
            candidates.extend(list(source or []))
        hosts: list[Any] = []
        seen: set[str] = set()
        for candidate in candidates:
            host = self._host_from_dvs_member(candidate)
            if host is None:
                continue
            key = self._entity_key(host)
            if key in seen:
                continue
            seen.add(key)
            hosts.append(host)
        return hosts

    def _host_from_dvs_member(self, member: Any) -> Any | None:
        for container_name in ("config", "runtime"):
            host = getattr(getattr(member, container_name, None), "host", None)
            if host is not None:
                return host
        for attr in ("host", "key"):
            host = getattr(member, attr, None)
            if host is not None:
                return host
        if getattr(member, "name", None) or getattr(member, "_moId", None):
            return member
        return None

    def _host_match_keys(self, host: Any) -> list[str]:
        if isinstance(host, str):
            return [host]
        keys = [self._entity_key(host)]
        moid = getattr(host, "_moId", None)
        name = self._entity_name(host)
        for key in (moid, name):
            text = str(key).strip() if key is not None else ""
            if text and text not in keys:
                keys.append(text)
        return keys

    def _entity_key(self, entity: Any) -> str:
        if isinstance(entity, str):
            return entity.strip()
        value = getattr(entity, "_moId", None) or getattr(entity, "name", None) or str(id(entity))
        return str(value).strip()

    def _security_policy_issues(
        self,
        policy: Any,
        switch_name: str,
        portgroup_name: str,
        *,
        scope: str = "portgroup",
        fallback_policy: Any | None = None,
    ) -> list[dict[str, Any]]:
        security = self._security_policy_object(policy)
        if security is None:
            return []
        fallback_security = self._security_policy_object(fallback_policy)
        checks = [
            ("allowPromiscuous", "混杂模式"),
            ("forgedTransmits", "Forged Transmits"),
            ("macChanges", "MAC Changes"),
        ]
        issues: list[dict[str, Any]] = []
        for attr, label in checks:
            value = self._effective_security_policy_value(security, attr, fallback_security)
            if value is True:
                issues.append(
                    {
                        "switch": switch_name,
                        "portgroup": portgroup_name,
                        "policy": label,
                        "current_value": "已启用",
                        "recommended_value": "禁用",
                        "risk_level": "P2" if attr == "allowPromiscuous" else "P3",
                        "scope": scope,
                    }
                )
        return issues

    def _security_policy_object(self, policy: Any) -> Any | None:
        if policy is None:
            return None
        return getattr(policy, "security", None) or policy

    def _effective_security_policy_value(self, security: Any, attr: str, fallback_security: Any | None = None) -> bool | None:
        value = getattr(security, attr, None)
        inherited = getattr(value, "inherited", None)
        if inherited is True:
            if fallback_security is not None and fallback_security is not security:
                return self._effective_security_policy_value(fallback_security, attr)
            return None
        if hasattr(value, "value"):
            nested_value = getattr(value, "value", None)
            if nested_value is None:
                if fallback_security is not None and fallback_security is not security:
                    return self._effective_security_policy_value(fallback_security, attr)
                return None
            value = nested_value
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            normalized = value.strip().casefold()
            if normalized in {"true", "yes", "1", "enabled"}:
                return True
            if normalized in {"false", "no", "0", "disabled"}:
                return False
        return None

    def _host_hardware_health_issues(self, host: Any) -> list[dict[str, Any]] | None:
        runtime = getattr(host, "runtime", None)
        health = getattr(runtime, "healthSystemRuntime", None) if runtime else None
        system_health = getattr(health, "systemHealthInfo", None) if health else None
        if system_health is None:
            return None
        sensors = list(getattr(system_health, "numericSensorInfo", []) or [])
        issues: list[dict[str, Any]] = []
        for sensor in sensors:
            status = self._sensor_health_status(sensor)
            if status not in {"red", "yellow"}:
                continue
            issues.append(
                {
                    "component": str(
                        getattr(sensor, "name", None)
                        or getattr(sensor, "sensorType", None)
                        or getattr(sensor, "id", None)
                        or "hardware sensor"
                    ),
                    "status": status,
                    "summary": str(getattr(sensor, "healthState", None) or getattr(sensor, "unitModifier", "") or ""),
                }
            )
        return issues

    def _sensor_health_status(self, sensor: Any) -> str:
        candidates = [
            getattr(getattr(sensor, "healthState", None), "key", None),
            getattr(getattr(sensor, "healthState", None), "label", None),
            getattr(sensor, "healthState", None),
            getattr(sensor, "status", None),
        ]
        for value in candidates:
            text = str(value or "").strip().lower()
            if text in {"red", "yellow", "green", "unknown"}:
                return text
        return ""

    def _host_power_policy(self, host: Any) -> dict[str, Any]:
        power_info = getattr(getattr(host, "config", None), "powerSystemInfo", None)
        current = getattr(power_info, "currentPolicy", None) if power_info else None
        if current is None:
            return {"policy": None, "high_performance": None}
        label = str(
            getattr(current, "shortName", None)
            or getattr(current, "name", None)
            or getattr(current, "description", None)
            or getattr(current, "key", "")
            or ""
        ).strip()
        key = str(getattr(current, "key", "") or "").strip().lower()
        if not (label or key):
            return {"policy": None, "high_performance": None}
        normalized = label.casefold()
        high_performance = (
            "high performance" in normalized
            or "static high performance" in normalized
            or "高性能" in label
            or key in {"1", "highperformance", "static"}
        )
        return {"policy": label or key or None, "high_performance": high_performance}

    def _host_resource_allocation(self, host: Any) -> dict[str, Any]:
        hardware = self._safe_getattr(host, "hardware", context="host.hardware")
        cpu_info = getattr(hardware, "cpuInfo", None)
        pcpu_count = getattr(cpu_info, "numCpuCores", None) or getattr(cpu_info, "numCpuThreads", None)
        memory_size = getattr(hardware, "memorySize", None)
        memory_capacity_mb = int(memory_size / (1024 * 1024)) if memory_size else None
        vcpu_allocated, memory_allocated_mb = self._host_vm_allocations(host)
        cpu_ratio = round(vcpu_allocated / pcpu_count, 2) if pcpu_count and vcpu_allocated is not None else None
        memory_ratio = round(memory_allocated_mb / memory_capacity_mb, 2) if memory_capacity_mb and memory_allocated_mb is not None else None
        overcommit = None
        if cpu_ratio is not None and memory_ratio is not None:
            overcommit = cpu_ratio >= HOST_CPU_OVERCOMMIT_RATIO_WARNING or memory_ratio >= HOST_MEMORY_OVERCOMMIT_RATIO_WARNING
        return {
            "pcpu_count": pcpu_count,
            "memory_capacity_mb": memory_capacity_mb,
            "vcpu_allocated": vcpu_allocated,
            "memory_allocated_mb": memory_allocated_mb,
            "vcpu_to_pcpu_ratio": cpu_ratio,
            "memory_allocation_ratio": memory_ratio,
            "resource_overcommit": overcommit,
        }

    def _host_vm_allocations(self, host: Any) -> tuple[int | None, int | None]:
        vms = self._safe_sequence(self._safe_getattr(host, "vm", context="host.vm"), context="host.vm")
        if vms is None:
            return None, None
        vcpu_allocated, memory_allocated_mb = 0, 0
        for vm in vms:
            runtime = self._safe_getattr(vm, "runtime", context="host.vm[].runtime")
            power_state = getattr(runtime, "powerState", None)
            if power_state in {"poweredOff", "suspended"}:
                continue
            config = self._safe_getattr(vm, "config", context="host.vm[].config")
            template = getattr(config, "template", None)
            if template is True:
                continue
            if power_state != "poweredOn" or template is not False:
                return None, None
            hardware = getattr(config, "hardware", None)
            vcpu = getattr(hardware, "numCPU", None)
            memory_mb = getattr(hardware, "memoryMB", None)
            vcpu_allocated = vcpu_allocated + vcpu if vcpu_allocated is not None and vcpu else None
            memory_allocated_mb = memory_allocated_mb + memory_mb if memory_allocated_mb is not None and memory_mb else None
        return vcpu_allocated, memory_allocated_mb

    def _collect_vsan_inventory(
        self,
        service_instance: Any,
        clusters: list[Any],
        vms: list[Any] | None = None,
        *,
        include_storage_policy: bool = True,
        include_object_inventory: bool = True,
    ) -> dict[str, Any]:
        vsan_clusters = [cluster for cluster in clusters if self._cluster_has_vsan_datastore(cluster)]
        if not vsan_clusters:
            return {"status": "not_applicable", "clusters": {}}
        stub = getattr(service_instance, "_stub", None)
        if stub is None:
            return {
                "status": "unsupported",
                "collection_error": "vSAN API unavailable: unsupported",
                "clusters": {},
            }
        try:
            import vsanapiutils  # type: ignore[import-not-found]
        except ImportError as exc:
            return {"status": "unsupported", "collection_error": self._exception_message(exc), "clusters": {}}
        try:
            vsan_version = self._resolve_vsan_api_version(vsanapiutils)
            try:
                mos = self._with_vsan_ssl_context(vsanapiutils.GetVsanVcMos, stub, version=vsan_version)
            except TypeError as exc:
                # Older bundled helper shims may expose the historical one-
                # argument signature. Keep that compatibility path explicit;
                # the real helper receives the negotiated version above.
                if "version" not in str(exc).lower() and "argument" not in str(exc).lower():
                    raise
                mos = self._with_vsan_ssl_context(vsanapiutils.GetVsanVcMos, stub)
        except Exception as exc:  # noqa: BLE001 - vSAN API availability depends on vCenter/vSAN version
            return {"status": self._exception_status(exc), "collection_error": self._exception_message(exc), "clusters": {}}

        if self._metrics is not None:
            for managed in mos.values():
                self._metrics.attach(getattr(managed, "_stub", None))
        summaries: dict[str, dict[str, Any]] = {}
        for cluster in vsan_clusters:
            name = self._entity_name(cluster)
            if not name:
                continue
            summaries[name] = self._collect_vsan_cluster_summary(
                cluster,
                mos,
                vsan_version,
                include_object_inventory=include_object_inventory,
            )
        storage_policy = (
            self._measure_collection("storage_policy", self._collect_vsan_storage_policy_status, service_instance, vsan_clusters, vms or [])
            if include_storage_policy
            else {"collection_status": "not_requested", "items": []}
        )
        object_policy = self._policy_summary_from_items(
            [
                item
                for summary in summaries.values()
                for item in (summary.get("storage_policy_summary") or {}).get("items", [])
            ],
            source="vsan_object_api",
            scope="vsan_object",
            coverage="object_only",
            pbm_confirmed=False,
            collection_status="collected",
        )
        effective_policy = storage_policy if self._policy_summary_has_data(storage_policy) else object_policy
        if not self._policy_summary_has_data(effective_policy):
            effective_policy = {
                "collection_status": "not_collected",
                "source": None,
                "scope": "unknown",
                "coverage": "unavailable",
                "pbm_confirmed": False,
                "evidence_count": 0,
                "checked_count": None,
                "compliant_count": None,
                "noncompliant_count": None,
                "unknown_count": None,
                "policy_categories": [],
                "items": [],
            }
        for summary in summaries.values():
            summary["storage_policy_summary"] = effective_policy
            summary["storage_policy_collection_status"] = effective_policy.get("collection_status")
            summary["storage_policy_source"] = effective_policy.get("source")
            summary["vsan_policy_checked_count"] = effective_policy.get("checked_count")
            summary["vsan_policy_compliant_count"] = effective_policy.get("compliant_count")
            summary["vsan_policy_noncompliant_count"] = effective_policy.get("noncompliant_count")
            summary["vsan_policy_unknown_count"] = effective_policy.get("unknown_count")
        return {
            "status": "collected",
            "vsan_api_version": vsan_version,
            "clusters": summaries,
            "storage_policy": storage_policy,
            "effective_storage_policy": effective_policy,
        }

    def _policy_summary_from_items(
        self,
        items: list[dict[str, Any]],
        *,
        source: str,
        scope: str,
        coverage: str,
        pbm_confirmed: bool,
        collection_status: str,
    ) -> dict[str, Any]:
        categories: dict[str, dict[str, Any]] = {}
        for item in items:
            policy_name = str(item.get("policy_name") or "").strip() or None
            policy_uuid = str(item.get("policy_uuid") or item.get("policy_id") or "").strip() or None
            key = policy_uuid or policy_name or "unknown-policy"
            category = categories.setdefault(
                key,
                {
                    "policy_name": policy_name or policy_uuid or "未命名策略",
                    "policy_uuid": policy_uuid,
                    "scope": scope,
                    "evidence_count": 0,
                    "checked_count": 0,
                    "compliant_count": 0,
                    "noncompliant_count": 0,
                    "unknown_count": 0,
                    "not_applicable_count": 0,
                },
            )
            category["evidence_count"] += 1
            status = str(item.get("status") or item.get("compliance_status") or "").casefold().replace("_", "")
            if status == "notapplicable":
                category["not_applicable_count"] += 1
            elif status:
                category["checked_count"] += 1
            if status == "compliant":
                category["compliant_count"] += 1
            elif status in {"noncompliant", "outofdate"}:
                category["noncompliant_count"] += 1
            else:
                category["unknown_count"] += 1
        policy_categories = sorted(
            categories.values(),
            key=lambda item: (str(item.get("policy_name") or ""), str(item.get("policy_uuid") or "")),
        )
        checked_count = sum(int(item["checked_count"]) for item in policy_categories)
        compliant_count = sum(int(item["compliant_count"]) for item in policy_categories)
        noncompliant_count = sum(int(item["noncompliant_count"]) for item in policy_categories)
        unknown_count = sum(int(item["unknown_count"]) for item in policy_categories)
        not_applicable_count = sum(int(item.get("not_applicable_count") or 0) for item in policy_categories)
        return {
            "collection_status": collection_status,
            "source": source,
            "scope": scope,
            "coverage": coverage,
            "pbm_confirmed": bool(pbm_confirmed),
            "evidence_count": len(items),
            "checked_count": checked_count if policy_categories else None,
            "compliant_count": compliant_count if policy_categories else None,
            "noncompliant_count": noncompliant_count if policy_categories else None,
            "unknown_count": unknown_count if policy_categories else None,
            "not_applicable_count": not_applicable_count if policy_categories else None,
            "policy_categories": policy_categories,
            "items": items[:500],
        }

    def _vsan_policy_index(self, vsan_inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
        index: dict[str, dict[str, Any]] = {}
        for summary in (vsan_inventory.get("clusters") or {}).values():
            for item in summary.get("object_inventory") or []:
                object_uuid = str(item.get("uuid") or "").strip()
                if not object_uuid:
                    continue
                policy_name = item.get("storage_policy_name")
                policy_uuid = item.get("spbm_profile_uuid") or item.get("storage_policy_uuid")
                status = item.get("spbm_compliance_status")
                if not any((policy_name, policy_uuid, status)):
                    continue
                index[object_uuid] = {
                    "status": status,
                    "policy": policy_uuid,
                    "policy_uuid": policy_uuid,
                    "policy_name": policy_name or policy_uuid,
                    "source": "vsan_object_api",
                    "scope": "vsan_object",
                    "coverage": "object_only",
                    "pbm_confirmed": False,
                    "object_uuid": object_uuid,
                }
        return index

    @staticmethod
    def _policy_summary_has_data(summary: dict[str, Any] | None) -> bool:
        if not isinstance(summary, dict):
            return False
        return bool(summary.get("policy_categories") or int(summary.get("evidence_count") or 0) > 0)

    def _resolve_vsan_api_version(self, vsanapiutils: Any) -> str:
        """Use the target's vSAN VMODL version instead of the SDK v3 default."""

        getter = getattr(vsanapiutils, "GetLatestVmodlVersion", None)
        if callable(getter):
            try:
                version = self._with_vsan_ssl_context(getter, self.host, self.port)
                if isinstance(version, str) and version.startswith("vsan.version."):
                    return version
            except Exception as exc:  # noqa: BLE001 - fallback keeps older SDKs usable
                self._record_collection_warning("vsan.vmodl_version", exc)
        return "vsan.version.version10"

    def _collect_vsan_storage_policy_status(self, service_instance: Any, clusters: list[Any], vms: list[Any] | None = None) -> dict[str, Any]:
        """Read cached REST compliance first; PBM is only a compatibility fallback."""

        rest_items: list[dict[str, Any]] = []
        vsan_vms = [vm for vm in (vms or []) if self._vm_on_vsan(vm) is True]
        self._prefetch_rest_storage_policies(vsan_vms)
        if vsan_vms:
            for vm in vsan_vms:
                vm_name = str(self._safe_getattr(vm, "name", "") or "")
                compliance = self._rest_storage_policy_compliance(vm)
                if compliance.get("collection_status") != "collected":
                    continue
                home = compliance.get("vm_home")
                if isinstance(home, dict) and home.get("status"):
                    rest_items.append({
                        "status": str(home.get("status")),
                        "scope": "vm_home",
                        "vm_name": vm_name,
                        "policy_id": home.get("policy"),
                        "policy_uuid": home.get("policy"),
                        "policy_name": home.get("policy_name"),
                    })
                for disk in (compliance.get("disks") or {}).values():
                    if isinstance(disk, dict) and disk.get("status"):
                        rest_items.append({
                            "status": str(disk.get("status")),
                            "scope": "disk",
                            "vm_name": vm_name,
                            "policy_id": disk.get("policy"),
                            "policy_uuid": disk.get("policy"),
                            "policy_name": disk.get("policy_name"),
                        })
        if rest_items:
            complete = all(self._rest_policy_cache.get(str(vm._moId), {}).get("collection_status") == "collected" for vm in vsan_vms)
            return self._policy_summary_from_items(
                rest_items,
                source="vcenter_rest.GET /api/vcenter/vm/{vm}/storage/policy/compliance",
                scope="vm_home_and_vmdk",
                coverage="full" if complete else "partial",
                pbm_confirmed=False,
                collection_status="collected" if complete else "partial",
            )

        source = "pbm_api:PbmComplianceManager.QueryByRollupComplianceStatus"
        missing = self._policy_summary_from_items(
            [], source=source, scope="vm_rollup", coverage="rollup_only", pbm_confirmed=False,
            collection_status="not_collected",
        )
        if not vsan_vms:
            return missing
        try:
            from pyVmomi import SoapStubAdapter, pbm

            vcenter_stub = getattr(service_instance, "_stub", None)
            version = pbm.compliance.ComplianceManager._GetMethodInfo("QueryByRollupComplianceStatus").version
            pbm_stub = SoapStubAdapter(
                host=self.host, port=self.port, path="/pbm/sdk", version=version,
                sslContext=tls_policy.create_ssl_context(), httpConnectionTimeout=self.timeout,
                sessionId=getattr(vcenter_stub, "sessionId", None),
            )
            if getattr(vcenter_stub, "cookie", None):
                pbm_stub.cookie = vcenter_stub.cookie
            if self._metrics is not None:
                self._metrics.attach(pbm_stub)
            try:
                manager = pbm.ServiceInstance("ServiceInstance", pbm_stub).RetrieveContent().complianceManager
                return self._read_pbm_rollup(manager, vsan_vms, source)
            finally:
                pbm_stub.DropConnections()
        except Exception as exc:  # noqa: BLE001 - cached results may be unavailable on older versions.
            self._collection_diagnostics.append({
                "context": "storage_policy.pbm_rollup", "status": self._exception_status(exc), "error_type": type(exc).__name__,
            })
            return missing

    def _read_pbm_rollup(self, manager, vms, source):
        names = {str(vm._moId): self._entity_name(vm) for vm in vms if getattr(vm, "_moId", None)}
        observations = {}
        for status in ("compliant", "nonCompliant", "outOfDate", "notApplicable", "unknown"):
            try:
                refs = manager.QueryByRollupComplianceStatus(status=status)
            except Exception as exc:
                if not observations:
                    raise
                self._collection_diagnostics.append({
                    "context": "storage_policy.pbm_rollup", "status": "partial", "error_type": type(exc).__name__,
                })
                break
            for ref in refs or []:
                key = str(getattr(ref, "key", "") or "")
                if key in names:
                    observations.setdefault(key, set()).add(status)
        items = []
        for key, statuses in observations.items():
            if len(statuses) == 1:
                status = next(iter(statuses))
                items.append({
                    "vm_name": names[key], "entity_id": key, "scope": "vm_rollup", "status": status,
                    "policy_id": None, "policy_uuid": None, "policy_name": None, "checked_at": None,
                    "compliance_status": status,
                })
        return self._policy_summary_from_items(
            items, source=source, scope="vm_rollup", coverage="rollup_only", pbm_confirmed=False,
            collection_status="partial" if items else "not_collected",
        )

    def _cluster_has_vsan_datastore(self, cluster: Any) -> bool:
        for datastore in getattr(cluster, "datastore", []) or []:
            summary = getattr(datastore, "summary", None)
            datastore_type = str(getattr(summary, "type", "") or "")
            if self._datastore_is_vsan(datastore, datastore_type):
                return True
        return False

    def _collect_vsan_cluster_summary(
        self,
        cluster: Any,
        mos: dict[str, Any],
        vsan_version: str | None = None,
        *,
        include_object_inventory: bool = True,
    ) -> dict[str, Any]:
        api_status = "collected"
        errors: list[str] = []
        config_info = None
        try:
            config_info = self._with_vsan_ssl_context(
                self._query_vsan_cluster_config,
                mos.get("vsan-cluster-config-system"),
                cluster,
            )
        except Exception as exc:  # noqa: BLE001 - record status and suppress customer findings
            api_status = self._exception_status(exc)
            errors.append(self._exception_message(exc))
        cluster_enabled = self._vsan_cluster_enabled(config_info)
        architecture = self._vsan_architecture(config_info)

        health_summary = None
        health_details: list[dict[str, Any]] | None = None
        native_overall_health = None
        native_overall_health_description = None
        native_timestamp = None
        physical_disks: list[dict[str, Any]] | None = None
        try:
            health_summary = self._with_vsan_ssl_context(
                self._query_vsan_health_summary,
                mos.get("vsan-cluster-health-system"),
                cluster,
            )
            native_overall_health = self._field(health_summary, "overallHealth")
            native_overall_health_description = self._field(health_summary, "overallHealthDescription")
            native_timestamp = self._field(health_summary, "timestamp")
            health_details = self._vsan_health_state_details(health_summary)
            physical_disks = self._vsan_physical_disk_details(health_summary)
        except Exception as exc:  # noqa: BLE001
            api_status = self._merge_api_status(api_status, self._exception_status(exc))
            errors.append(self._exception_message(exc))
        health_issues = self._extract_vsan_health_issues(health_summary)
        object_issues = self._vsan_object_issues_from_health_issues(health_issues)

        disk_issues: list[dict[str, Any]] | None = []
        disk_inventory: dict[str, Any] = {"disk_group_count": None, "cache_disk_count": None, "capacity_disk_count": None, "disk_topology": None}
        native_capacity = self._query_vsan_space_usage(mos.get("vsan-cluster-space-report-system"), cluster)
        try:
            disk_system = mos.get("vsan-disk-management-system")
            disk_inventory = self._query_vsan_disk_inventory(disk_system, cluster)
            disk_issues = self._with_vsan_ssl_context(
                self._query_vsan_disk_issues,
                disk_system,
                cluster,
            )
        except Exception as exc:  # noqa: BLE001
            api_status = self._merge_api_status(api_status, self._exception_status(exc))
            errors.append(self._exception_message(exc))
            disk_issues = None

        resync_summary: dict[str, Any] | None = None
        object_inventory: dict[str, Any] | None = None
        object_system = mos.get("vsan-cluster-object-system") or mos.get("vsan-object-system")
        if include_object_inventory:
            try:
                object_inventory = self._query_vsan_object_inventory(object_system, cluster)
            except Exception as exc:  # noqa: BLE001 - object inventory is an independent optional module
                api_status = self._merge_api_status(api_status, self._exception_status(exc))
                errors.append(self._exception_message(exc))
        try:
            resync_summary = self._with_vsan_ssl_context(
                self._query_vsan_resync_summary,
                object_system,
                cluster,
            )
        except Exception as exc:  # noqa: BLE001
            api_status = self._merge_api_status(api_status, self._exception_status(exc))
            errors.append(self._exception_message(exc))

        if cluster_enabled is None:
            api_status = self._merge_api_status(api_status, "not_collected")
        if health_issues is None:
            api_status = self._merge_api_status(api_status, "not_collected")
        if disk_issues is None:
            api_status = self._merge_api_status(api_status, "not_collected")
        if resync_summary is None:
            api_status = self._merge_api_status(api_status, "not_collected")

        health_count = None if health_issues is None else len(health_issues)
        disk_count = None if disk_issues is None else len(disk_issues)
        object_count = None if object_issues is None else len(object_issues)
        resync_count = None if resync_summary is None else resync_summary.get("object_count")
        counts = [health_count, disk_count, object_count, resync_count]
        issue_count = None if any(value is None for value in counts) else sum(int(value or 0) for value in counts)
        if issue_count is not None and cluster_enabled is False:
            issue_count += 1
        return {
            "api_status": api_status,
            "collection_error": "; ".join(error for error in errors if error) or None,
            "source": {
                "transport": "vsan_management_api",
                "managed_object": "VsanVcClusterConfigSystem/VsanVcClusterHealthSystem/VsanObjectSystem",
                "vmodl_version": vsan_version,
            },
            "cluster_enabled": cluster_enabled,
            "architecture": architecture,
            "native_overall_health": native_overall_health,
            "native_overall_health_description": native_overall_health_description,
            "native_timestamp": self._vsan_scalar(native_timestamp),
            "health_checks": health_details,
            "standard_health_checks": vsan_standard_health.read_checks(health_summary),
            "physical_disks": physical_disks,
            "health_issue_count": health_count,
            "disk_health_issue_count": disk_count,
            "object_health_issue_count": object_count,
            "resync_object_count": resync_count,
            "resync_bytes": None if resync_summary is None else resync_summary.get("bytes"),
            "issue_count": issue_count,
            "health_issues": health_issues,
            "disk_health_issues": disk_issues,
            "object_health_issues": object_issues,
            **disk_inventory,
            "object_count": (object_inventory or {}).get("object_count") if object_inventory and object_inventory.get("object_count") is not None else self._extract_vsan_object_count(health_summary),
            "object_count_source": (object_inventory or {}).get("object_count_source"),
            "vmdk_count": (object_inventory or {}).get("vmdk_count") if object_inventory and object_inventory.get("vmdk_count") is not None else self._extract_vsan_vmdk_count(health_summary),
            # Do not promote vSAN ObjectInformation's SPBM enrichment to the
            # PBM compliance result used by the standard policy check. The
            # former is retained as cross-evidence; PBM has its own status.
            "policy_noncompliant_count": self._extract_vsan_policy_noncompliant_count(health_summary),
            "vsan_object_spbm_noncompliant_count": (object_inventory or {}).get("policy_noncompliant_count"),
            "storage_policy_summary": (object_inventory or {}).get("storage_policy_summary") or {},
            "storage_policy_collection_status": "not_collected",
            "storage_policy_source": None,
            "native_capacity": native_capacity,
            "object_inventory": (object_inventory or {}).get("objects", []),
            "vmdk_inventory": (object_inventory or {}).get("vmdks", []),
            "object_inventory_status": (object_inventory or {}).get("collection_status", "not_collected"),
            "resync_object_count_source": None if resync_summary is None else resync_summary.get("object_count_source"),
            "resync_bytes_source": None if resync_summary is None else resync_summary.get("bytes_source"),
            "resync_active_object_count": None if resync_summary is None else resync_summary.get("active"),
            "resync_queued_object_count": None if resync_summary is None else resync_summary.get("queued"),
            "resync_suspended_object_count": None if resync_summary is None else resync_summary.get("suspended"),
        }

    def _vsan_scalar(self, value: Any) -> Any:
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        try:
            return value.isoformat()
        except Exception:
            return str(value)

    def _query_vsan_space_usage(self, space_system: Any, cluster: Any) -> dict[str, Any]:
        source = {
            "transport": "vsan_management_api",
            "managed_object": "VsanSpaceReportSystem",
            "method": "QuerySpaceUsage",
        }
        if space_system is None:
            return {"collection_status": "unavailable", "coverage": "basic_datastore", "source": source}
        method = getattr(space_system, "QuerySpaceUsage", None) or getattr(space_system, "VsanQuerySpaceUsage", None)
        if not callable(method):
            return {"collection_status": "unsupported", "coverage": "basic_datastore", "source": source}
        try:
            try:
                usage = method(cluster=cluster, whatifCapacityOnly=False)
            except TypeError:
                usage = method(cluster=cluster)
            total = self._first_int_attr(usage, ("totalCapacityB",), default=None)
            free = self._first_int_attr(usage, ("freeCapacityB",), default=None)
            used = total - free if total is not None and free is not None else None
            threshold = self._field(usage, "capacityHealthThreshold")
            overview = self._field(usage, "spaceOverview")
            detail = self._field(self._field(usage, "spaceDetail"), "spaceUsageByObjectType")
            return {
                "collection_status": "collected",
                "coverage": "native_vsan",
                "source": source,
                "return_type": f"{type(usage).__module__}.{type(usage).__name__}",
                "total_capacity_bytes": total,
                "free_capacity_bytes": free,
                "used_capacity_bytes": used,
                "used_percent": round(used / total * 100, 2) if total else None,
                "capacity_health_threshold": {
                    "warning_bytes": self._first_int_attr(threshold, ("yellowValue",), default=None),
                    "error_bytes": self._first_int_attr(threshold, ("redValue",), default=None),
                    "enabled": self._field(threshold, "enabled"),
                },
                "uncommitted_bytes": self._first_int_attr(usage, ("uncommittedB",), default=None),
                "space_overview": {
                    "physical_used_bytes": self._first_int_attr(overview, ("physicalUsedB",), default=None),
                    "used_bytes": self._first_int_attr(overview, ("usedB",), default=None),
                    "overhead_bytes": self._first_int_attr(overview, ("overheadB",), default=None),
                    "primary_capacity_bytes": self._first_int_attr(overview, ("primaryCapacityB",), default=None),
                    "reserved_capacity_bytes": self._first_int_attr(overview, ("reservedCapacityB",), default=None),
                },
                "space_by_object_type": [
                    {
                        "object_type": self._field(item, "objType", "objTypeExt"),
                        "physical_used_bytes": self._first_int_attr(item, ("physicalUsedB",), default=None),
                        "used_bytes": self._first_int_attr(item, ("usedB",), default=None),
                        "overhead_bytes": self._first_int_attr(item, ("overheadB",), default=None),
                        "primary_capacity_bytes": self._first_int_attr(item, ("primaryCapacityB",), default=None),
                    }
                    for item in detail or []
                ],
                "efficient_capacity": self._vsan_scalar(self._field(usage, "efficientCapacity")),
                "space_efficiency_ratio": self._vsan_scalar(self._field(usage, "spaceEfficiencyRatio")),
            }
        except Exception as exc:  # noqa: BLE001 - native capacity has datastore fallback
            return {
                "collection_status": self._exception_status(exc),
                "coverage": "basic_datastore",
                "collection_error": self._exception_message(exc),
                "source": source,
            }

    def _vsan_health_state_details(self, summary: Any) -> list[dict[str, Any]] | None:
        if summary is None:
            return None
        object_health = self._field(summary, "objectHealth", "object_health")
        details = self._field(object_health, "objectHealthDetail", "object_health_detail")
        if details is None:
            return []
        result: list[dict[str, Any]] = []
        for item in details or []:
            uuids = self._field(item, "objUuids", "objectUuids") or []
            result.append(
                {
                    "health": self._field(item, "health", "status", "state"),
                    "num_objects": self._first_int_attr(item, ("numObjects", "numberOfObjects", "objectCount"), default=None),
                    "object_uuids": [str(uuid) for uuid in list(uuids)[:500]],
                }
            )
        return result

    def _vsan_physical_disk_details(self, summary: Any) -> list[dict[str, Any]] | None:
        if summary is None:
            return None
        host_summaries = self._field(summary, "physicalDisksHealth")
        if host_summaries is None:
            return None
        result: list[dict[str, Any]] = []
        for host_summary in host_summaries or []:
            hostname = self._first_text_attr(host_summary, ("hostname",), default="") or None
            for disk in self._field(host_summary, "disks") or []:
                scsi_disk = self._field(disk, "scsiDisk")
                result.append(
                    {
                        "host": hostname,
                        "name": self._first_text_attr(disk, ("name",), default="") or None,
                        "uuid": self._first_text_attr(disk, ("uuid",), default="") or None,
                        "summary_health": self._first_text_attr(disk, ("summaryHealth",), default="") or None,
                        "operational_health": self._first_text_attr(disk, ("operationalHealth",), default="") or None,
                        "operational_health_description": self._first_text_attr(disk, ("operationalHealthDescription",), default="") or None,
                        "capacity_health": self._first_text_attr(disk, ("capacityHealth",), default="") or None,
                        "capacity_bytes": self._first_int_attr(disk, ("capacity",), default=None),
                        "used_capacity_bytes": self._first_int_attr(disk, ("usedCapacity",), default=None),
                        "in_cmmds": self._field(disk, "inCmmds"),
                        "in_vsi": self._field(disk, "inVsi"),
                        "disk_group_uuid": self._first_text_attr(disk, ("vsanDiskGroupUuid",), default="") or None,
                        "scsi_device": self._first_text_attr(scsi_disk, ("canonicalName", "deviceName"), default="") or None,
                    }
                )
        return result

    def _query_vsan_object_inventory(self, object_system: Any, cluster: Any) -> dict[str, Any]:
        if object_system is None:
            return {"collection_status": "unavailable", "object_count": None, "object_count_source": None, "vmdk_count": None, "policy_noncompliant_count": None, "objects": [], "vmdks": []}
        query = getattr(object_system, "QueryObjectIdentities", None) or getattr(object_system, "queryObjectIdentities", None)
        if not callable(query):
            return {"collection_status": "unsupported", "object_count": None, "object_count_source": None, "vmdk_count": None, "policy_noncompliant_count": None, "objects": [], "vmdks": []}
        try:
            try:
                response = query(cluster=cluster, objUuids=None, objTypes=None, includeHealth=True, includeObjIdentity=True, includeSpaceSummary=False)
            except TypeError:
                response = query(cluster=cluster, includeHealth=True, includeObjIdentity=True)
            identities = self._field(response, "identities") or []
            objects: list[dict[str, Any]] = []
            vmdks: list[dict[str, Any]] = []
            for identity in identities:
                object_uuid = self._field(identity, "uuid", "vsanObjectUuid", "objectUuid")
                object_type = self._field(identity, "type", "objectType")
                item = {
                    "uuid": str(object_uuid) if object_uuid else None,
                    "object_type": str(object_type) if object_type else None,
                    "description": self._field(identity, "description"),
                    "health": self._field(identity, "health", "status"),
                    "vm_instance_uuid": self._field(identity, "vmInstanceUuid"),
                    "storage_policy_name": self._field(identity, "spbmProfileName"),
                    "storage_policy_uuid": self._field(identity, "spbmProfileUuid"),
                }
                objects.append(item)
                if str(object_type or "").casefold() == "vdisk":
                    vmdks.append({
                        "object_uuid": item["uuid"],
                        "vmdk_name": item["description"],
                        "vm_instance_uuid": item["vm_instance_uuid"],
                        "policy_name": item["storage_policy_name"],
                        "policy_uuid": item["storage_policy_uuid"],
                    })
            info_method = (
                getattr(object_system, "VosQueryVsanObjectInformation", None)
                or getattr(object_system, "QueryVsanObjectInformation", None)
                or getattr(object_system, "queryVsanObjectInformation", None)
            )
            compliance_checked = 0
            noncompliant = 0
            unknown = 0
            compliance_status = "unsupported" if not callable(info_method) else "not_collected"
            if callable(info_method) and objects:
                try:
                    from pyVmomi import vim
                    specs = [vim.cluster.VsanObjectQuerySpec(uuid=item["uuid"]) for item in objects if item.get("uuid")]
                    info_items = info_method(cluster=cluster, vsanObjectQuerySpecs=specs) if specs else []
                    compliance_status = "collected"
                    info_by_uuid = {str(self._field(item, "vsanObjectUuid", "uuid")): item for item in info_items or []}
                    for item in objects:
                        info = info_by_uuid.get(str(item.get("uuid")))
                        if info is None:
                            continue
                        item["health"] = self._field(info, "vsanHealth", "health", "status")
                        item["spbm_profile_uuid"] = self._field(info, "spbmProfileUuid") or item.get("storage_policy_uuid")
                        item["policy_attributes"] = self._field(info, "policyAttributes")
                        compliance = self._field(info, "spbmComplianceResult")
                        item["spbm_compliance_status"] = self._field(compliance, "complianceStatus", "status")
                        status = str(item.get("spbm_compliance_status") or "").casefold().replace("_", "")
                        if status:
                            compliance_checked += 1
                        if status in {"noncompliant", "outofdate"}:
                            noncompliant += 1
                        elif status not in {"compliant"}:
                            unknown += 1
                    if compliance_checked == 0:
                        compliance_status = "unavailable"
                except Exception as exc:  # noqa: BLE001 - object identity remains usable when enrichment is unavailable
                    self._record_collection_warning("vsan.object_information", exc)
                    compliance_status = self._exception_status(exc)
            object_by_uuid = {str(item.get("uuid")): item for item in objects if item.get("uuid")}
            for vmdk in vmdks:
                enriched = object_by_uuid.get(str(vmdk.get("object_uuid")))
                if enriched is None:
                    continue
                vmdk["policy_name"] = enriched.get("storage_policy_name")
                vmdk["policy_uuid"] = enriched.get("spbm_profile_uuid") or enriched.get("storage_policy_uuid")
                vmdk["compliance_status"] = enriched.get("spbm_compliance_status")
            policy_items = [
                {
                    "object_uuid": item.get("uuid"),
                    "object_type": item.get("object_type"),
                    "vmdk_name": item.get("description"),
                    "policy_name": item.get("storage_policy_name"),
                    "policy_uuid": item.get("spbm_profile_uuid") or item.get("storage_policy_uuid"),
                    "status": item.get("spbm_compliance_status"),
                }
                for item in objects
                if item.get("storage_policy_name") or item.get("storage_policy_uuid") or item.get("spbm_profile_uuid") or item.get("spbm_compliance_status")
            ]
            object_policy_summary = self._policy_summary_from_items(
                policy_items,
                source="vsan_object_api",
                scope="vsan_object",
                coverage="object_only",
                pbm_confirmed=False,
                collection_status="collected" if policy_items else "not_collected",
            )
            object_policy_summary["compliance_collection_status"] = compliance_status
            return {
                "collection_status": "collected",
                "object_count": len(objects),
                "object_count_source": "VsanObjectSystem.QueryObjectIdentities.identities",
                "vmdk_count": len(vmdks),
                "policy_noncompliant_count": noncompliant if compliance_checked else None,
                "policy_checked_count": compliance_checked if compliance_checked else None,
                "policy_unknown_count": unknown if compliance_checked else None,
                "storage_policy_summary": object_policy_summary,
                "objects": objects,
                "vmdks": vmdks,
            }
        except Exception:
            raise

    def _vsan_architecture(self, config_info: Any) -> str | None:
        if config_info is None:
            return None
        for owner in (config_info, getattr(config_info, "defaultConfig", None), getattr(config_info, "config", None)):
            value = getattr(owner, "vsanEsaEnabled", None) if owner is not None else None
            if value is True:
                return "esa"
            if value is False:
                return "osa"
        return None

    def _query_vsan_disk_inventory(self, disk_system: Any, cluster: Any) -> dict[str, Any]:
        if disk_system is None:
            return {"disk_group_count": None, "cache_disk_count": None, "capacity_disk_count": None, "disk_topology": None}
        topology: list[dict[str, Any]] = []
        readable = False
        for host in getattr(cluster, "host", []) or []:
            try:
                mappings = disk_system.QueryDiskMappings(host=host)
            except TypeError:
                mappings = disk_system.QueryDiskMappings(host)
            if mappings is not None:
                readable = True
            groups = []
            for mapping in self._as_sequence(mappings):
                group = self._disk_group_from_mapping(mapping)
                if group is not None:
                    groups.append(group)
            topology.append({"host": self._entity_name(host), "disk_groups": groups})
        if not readable:
            return {"disk_group_count": None, "cache_disk_count": None, "capacity_disk_count": None, "disk_topology": None}
        all_groups = [group for host in topology for group in host["disk_groups"]]
        return {
            "disk_group_count": len(all_groups),
            "cache_disk_count": sum(1 for group in all_groups if group.get("cache_disk")),
            "capacity_disk_count": sum(len(group.get("capacity_disks") or []) for group in all_groups),
            "disk_topology": topology,
        }

    def _as_sequence(self, value: Any) -> list[Any]:
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            return list(value)
        for key in ("diskMapping", "diskMapInfo", "diskGroup", "diskGroups"):
            nested = self._field(value, key)
            if nested is not None and nested is not value:
                return self._as_sequence(nested)
        return [value]

    def _field(self, value: Any, *names: str) -> Any:
        for name in names:
            if isinstance(value, dict) and name in value:
                return value[name]
            try:
                result = getattr(value, name)
            except Exception:
                continue
            if result is not None:
                return result
        return None

    def _disk_group_from_mapping(self, mapping: Any) -> dict[str, Any] | None:
        group = self._field(mapping, "mapping", "diskMapping", "diskMapInfo", "diskGroup", "group") or mapping
        cache = self._field(group, "ssd", "cacheDisk", "cacheDiskInfo", "cacheDiskUuid", "cacheDiskId")
        capacity = self._field(group, "nonSsd", "capacityDisks", "capacityDisk", "capacityDiskInfo", "capacityDiskUuid", "capacityDiskId")
        cache_value = self._disk_identity(cache)
        capacity_values = [self._disk_identity(item) for item in self._as_sequence(capacity)]
        capacity_values = [item for item in capacity_values if item]
        if not cache_value and not capacity_values:
            return None
        return {"id": self._disk_identity(self._field(group, "uuid", "id", "diskGroupId")) or "未记录", "cache_disk": cache_value, "capacity_disks": capacity_values}

    def _disk_identity(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, (str, int, float)):
            return str(value)
        return str(self._field(value, "canonicalName", "displayName", "name", "uuid", "deviceName", "id") or "")

    def _extract_vsan_object_count(self, summary: Any) -> int | None:
        return self._first_int_attr(summary, ("totalObjects", "objectCount", "totalObjectCount"), default=None)

    def _extract_vsan_vmdk_count(self, summary: Any) -> int | None:
        return self._first_int_attr(summary, ("vmdkCount", "totalVmdks", "totalVMDKs"), default=None)

    def _extract_vsan_policy_noncompliant_count(self, summary: Any) -> int | None:
        return self._first_int_attr(summary, ("nonCompliantObjects", "nonCompliantCount", "noncompliantCount"), default=None)

    def _query_vsan_cluster_config(self, config_system: Any, cluster: Any) -> Any:
        if config_system is None:
            raise RuntimeError("vSAN cluster config system is unavailable")
        for method_name in ("VsanClusterGetConfig", "GetConfigInfoEx"):
            method = getattr(config_system, method_name, None)
            if method is None:
                continue
            try:
                return method(cluster=cluster)
            except TypeError:
                return method(cluster)
        raise RuntimeError("vSAN cluster config method is unavailable")

    def _query_vsan_health_summary(self, health_system: Any, cluster: Any) -> Any:
        if health_system is None:
            raise RuntimeError("vSAN cluster health system is unavailable")
        for method_name in ("VsanQueryVcClusterHealthSummary", "QueryClusterHealthSummary"):
            method = getattr(health_system, method_name, None)
            if method is None:
                continue
            for kwargs in (
                {"cluster": cluster, "fetchFromCache": True},
                {"cluster": cluster},
            ):
                try:
                    return method(**kwargs)
                except TypeError:
                    continue
            try:
                return method(cluster)
            except TypeError:
                continue
        raise RuntimeError("vSAN cluster health summary method is unavailable")

    def _query_vsan_disk_issues(self, disk_system: Any, cluster: Any) -> list[dict[str, Any]]:
        if disk_system is None:
            raise RuntimeError("vSAN disk management system is unavailable")
        issues: list[dict[str, Any]] = []
        for host in getattr(cluster, "host", []) or []:
            try:
                mappings = disk_system.QueryDiskMappings(host=host)
            except TypeError:
                mappings = disk_system.QueryDiskMappings(host)
            for issue in self._extract_vsan_disk_issues(mappings, self._entity_name(host)):
                issues.append(issue)
        return issues

    def _query_vsan_resync_summary(self, object_system: Any, cluster: Any) -> dict[str, Any]:
        if object_system is None:
            raise RuntimeError("vSAN object system is unavailable")
        try:
            summary = object_system.QuerySyncingVsanObjectsSummary(cluster=cluster)
        except TypeError:
            summary = object_system.QuerySyncingVsanObjectsSummary(cluster)
        object_field_names = (
            "totalObjectsToSync",
            "totalSyncingObjects",
            "syncingObjectCount",
            "syncingObjectsCount",
            "objectCount",
            "totalObjects",
        )
        bytes_field_names = (
            "totalBytesToSync",
            "bytesToSync",
            "totalSyncingBytes",
            "syncingBytes",
        )
        recovery = self._field(summary, "syncingObjectRecoveryDetails")
        return {
            "object_count": self._first_int_attr(
                summary,
                object_field_names,
                default=None,
            ),
            "bytes": self._first_int_attr(
                summary,
                bytes_field_names,
                default=None,
            ),
            "object_count_source": next((name for name in object_field_names if self._field(summary, name) is not None), None),
            "bytes_source": next((name for name in bytes_field_names if self._field(summary, name) is not None), None),
            "active": self._first_int_attr(recovery, ("activeObjectsToSync",), default=None),
            "queued": self._first_int_attr(recovery, ("queuedObjectsToSync",), default=None),
            "suspended": self._first_int_attr(recovery, ("suspendedObjectsToSync",), default=None),
        }

    def _vsan_cluster_enabled(self, config_info: Any) -> bool | None:
        if config_info is None:
            return None
        for owner in (config_info, getattr(config_info, "defaultConfig", None), getattr(config_info, "config", None)):
            value = getattr(owner, "enabled", None) if owner is not None else None
            if value is not None:
                return bool(value)
        return None

    def _extract_vsan_health_issues(self, summary: Any) -> list[dict[str, Any]] | None:
        if summary is None:
            return None
        issues: list[dict[str, Any]] = []
        for item in self._walk_public_objects(summary):
            status = self._vsan_status_from_object(item)
            if status is None or not self._is_vsan_bad_status(status):
                continue
            object_count = self._first_int_attr(item, ("numObjects", "num_objects", "objectCount"), default=None)
            if object_count is not None and object_count <= 0:
                continue
            name = self._first_text_attr(
                item,
                ("testName", "name", "label", "title", "id", "testId", "groupName", "groupId"),
                default="vSAN health check",
            )
            issues.append({"component": name, "status": status, "summary": self._short_object_summary(item)})
        return self._dedupe_issue_dicts(issues)

    def _extract_vsan_object_issues(self, summary: Any) -> list[dict[str, Any]] | None:
        return self._vsan_object_issues_from_health_issues(self._extract_vsan_health_issues(summary))

    def _vsan_object_issues_from_health_issues(
        self, health_issues: list[dict[str, Any]] | None,
    ) -> list[dict[str, Any]] | None:
        if health_issues is None:
            return None
        object_terms = ("object", "component", "compliance", "inaccessible", "对象", "组件", "合规")
        return [
            dict(issue)
            for issue in health_issues
            if any(term in f"{issue.get('component', '')} {issue.get('summary', '')}".casefold() for term in object_terms)
        ]

    def _extract_vsan_disk_issues(self, mappings: Any, host_name: str) -> list[dict[str, Any]]:
        issues: list[dict[str, Any]] = []
        for item in self._walk_public_objects(mappings):
            status = self._vsan_status_from_object(item)
            if status is None or not self._is_vsan_disk_bad_status(status):
                continue
            disk_name = self._first_text_attr(
                item,
                ("canonicalName", "displayName", "name", "uuid", "deviceName", "ssdUuid", "diskUuid"),
                default="vSAN disk",
            )
            issues.append(
                {
                    "host": host_name,
                    "disk": disk_name,
                    "status": status,
                    "summary": self._short_object_summary(item),
                }
            )
        return self._dedupe_issue_dicts(issues)

    def _vsan_datastore_info(
        self,
        datastore_is_vsan: bool | None,
        cluster_names: list[str],
        used_percent: float | None,
        free_gb: float | None,
        capacity_gb: float | None,
        capacity_issue: bool | None,
        vsan_inventory: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not datastore_is_vsan:
            return {
                "vsan_used_percent": None,
                "vsan_free_gb": None,
                "vsan_capacity_issue": None,
                "vsan_api_status": None,
                "vsan_collection_error": None,
                "vsan_cluster_enabled": None,
                "vsan_cluster_names": [],
                "vsan_health_issue_count": None,
                "vsan_disk_health_issue_count": None,
                "vsan_object_health_issue_count": None,
                "vsan_resync_object_count": None,
                "vsan_resync_bytes": None,
                "vsan_issue_count": None,
                "vsan_health_issues": None,
                "vsan_disk_health_issues": None,
                "vsan_object_health_issues": None,
                "vsan_physical_disks": None,
            }
        summaries = (vsan_inventory or {}).get("clusters", {})
        selected = [summaries[name] for name in cluster_names if name in summaries]
        if not selected:
            status = (vsan_inventory or {}).get("status") or "not_collected"
            return {
                "vsan_used_percent": used_percent,
                "vsan_free_gb": free_gb,
                "vsan_capacity_issue": capacity_issue,
                "vsan_api_status": status,
                "vsan_collection_error": (vsan_inventory or {}).get("collection_error") or "vSAN cluster mapping was not collected",
                "vsan_cluster_enabled": None,
                "vsan_cluster_names": cluster_names,
                "vsan_health_issue_count": None,
                "vsan_disk_health_issue_count": None,
                "vsan_object_health_issue_count": None,
                "vsan_resync_object_count": None,
                "vsan_resync_bytes": None,
                "vsan_issue_count": None,
                "vsan_health_issues": None,
                "vsan_disk_health_issues": None,
                "vsan_object_health_issues": None,
                "vsan_physical_disks": None,
            }
        status = "collected"
        errors: list[str] = []
        enabled_values: list[bool] = []
        health_values: list[list[dict[str, Any]] | None] = []
        disk_values: list[list[dict[str, Any]] | None] = []
        object_values: list[list[dict[str, Any]] | None] = []
        resync_values: list[int | None] = []
        resync_byte_values: list[int | None] = []
        physical_disk_values: list[list[dict[str, Any]] | None] = []
        for summary in selected:
            status = self._merge_api_status(status, str(summary.get("api_status") or "not_collected"))
            if summary.get("collection_error"):
                errors.append(str(summary.get("collection_error")))
            if summary.get("cluster_enabled") is not None:
                enabled_values.append(bool(summary.get("cluster_enabled")))
            health_values.append(summary.get("health_issues"))
            disk_values.append(summary.get("disk_health_issues"))
            object_values.append(summary.get("object_health_issues"))
            resync_values.append(summary.get("resync_object_count"))
            resync_byte_values.append(summary.get("resync_bytes"))
            physical_disk_values.append(summary.get("physical_disks"))
        cluster_enabled = all(enabled_values) if enabled_values else None
        health_issues = None if any(value is None for value in health_values) else [issue for values in health_values for issue in (values or [])]
        disk_issues = None if any(value is None for value in disk_values) else [issue for values in disk_values for issue in (values or [])]
        object_issues = None if any(value is None for value in object_values) else [issue for values in object_values for issue in (values or [])]
        resync_count = None if any(value is None for value in resync_values) else sum(int(value or 0) for value in resync_values)
        resync_bytes = None if any(value is None for value in resync_byte_values) else sum(int(value or 0) for value in resync_byte_values)
        physical_disks = None if any(value is None for value in physical_disk_values) else [disk for values in physical_disk_values for disk in (values or [])]
        # Resync is an operational state, not a failure by itself. It is shown
        # in the report but does not create a customer risk until health/object
        # evidence also indicates an abnormal condition.
        # Capacity is owned by the capacity rule; DS-020 is limited to actual
        # vSAN health/object/disk evidence. Resync is intentionally excluded.
        issue_count = None if status != "collected" or cluster_enabled is None or any(value is None for value in (health_issues, disk_issues, object_issues)) else (
            (0 if cluster_enabled is not False else 1) + len(health_issues) + len(disk_issues) + len(object_issues)
        )
        standard_health = vsan_standard_health.summarize_checks(selected)
        if standard_health is not None:
            issue_count = standard_health["issue_count"]
        return {
            "vsan_used_percent": used_percent,
            "vsan_free_gb": free_gb,
            "vsan_capacity_issue": capacity_issue,
            "vsan_capacity_status": ("unknown" if used_percent is None else
                                     "high" if used_percent >= VSAN_DATASTORE_USED_WARNING_PERCENT else
                                     "attention" if used_percent >= VSAN_DATASTORE_USED_ATTENTION_PERCENT else "normal"),
            "vsan_standard_health": standard_health,
            "vsan_api_status": status,
            "vsan_collection_error": "; ".join(errors) or None,
            "vsan_cluster_enabled": cluster_enabled,
            "vsan_cluster_names": cluster_names,
            "vsan_health_issue_count": None if health_issues is None else len(health_issues),
            "vsan_disk_health_issue_count": None if disk_issues is None else len(disk_issues),
            "vsan_object_health_issue_count": None if object_issues is None else len(object_issues),
            "vsan_resync_object_count": resync_count,
            "vsan_resync_bytes": resync_bytes,
            "vsan_issue_count": issue_count,
            "vsan_health_issues": health_issues,
            "vsan_disk_health_issues": disk_issues,
            "vsan_object_health_issues": object_issues,
            "vsan_physical_disks": physical_disks,
            "vsan_architecture": next((summary.get("architecture") for summary in selected if summary.get("architecture")), None),
            "vsan_disk_group_count": self._sum_summary_numeric(selected, "disk_group_count"),
            "vsan_cache_disk_count": self._sum_summary_numeric(selected, "cache_disk_count"),
            "vsan_capacity_disk_count": self._sum_summary_numeric(selected, "capacity_disk_count"),
            "vsan_object_count": self._sum_summary_numeric(selected, "object_count"),
            "vsan_vmdk_count": self._sum_summary_numeric(selected, "vmdk_count"),
            "vsan_policy_noncompliant_count": self._sum_summary_numeric(selected, "policy_noncompliant_count"),
            "disk_topology": [topology for summary in selected for topology in (summary.get("disk_topology") or [])],
        }

    def _sum_summary_numeric(self, summaries: list[dict[str, Any]], key: str) -> int | None:
        values = [item.get(key) for item in summaries]
        if not values or any(value is None for value in values):
            return None
        return sum(int(value or 0) for value in values)

    def _merge_api_status(self, current: str, candidate: str) -> str:
        priority = {
            "collected": 0,
            "not_collected": 1,
            "unsupported": 2,
            "unavailable": 3,
            "api_error": 4,
            "permission_denied": 5,
        }
        return candidate if priority.get(candidate, 3) > priority.get(current, 3) else current

    def _exception_status(self, exc: Exception) -> str:
        from vstacklens.collection.diagnostics import exception_category
        category = exception_category(exc)
        return "unavailable" if category in {"timeout", "connection_error", "certificate_verification_failed"} else category

    def _exception_message(self, exc: Exception) -> str:
        self._record_collection_warning("vsan.optional_api", exc)
        reason = {
            "permission_denied": "permission_denied",
            "unsupported": "unsupported",
            "unavailable": self._unavailable_reason(exc),
            "api_error": "api_error",
            "authentication_failed": "authentication_failed",
            "dependency_missing": "dependency_missing",
        }.get(self._exception_status(exc), "api_error")
        return f"vSAN API unavailable: {reason}"

    def _unavailable_reason(self, exc: Exception) -> str:
        text = f"{type(exc).__name__} {exc}".casefold()
        if isinstance(exc, (TimeoutError, socket.timeout)) or "timeout" in text or "timed out" in text:
            return "timeout"
        if isinstance(exc, ssl.SSLError) or "ssl" in text or "certificate" in text:
            return "ssl_error"
        if isinstance(exc, OSError):
            return "network_error"
        return "unavailable"

    def _with_vsan_ssl_context(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if self.ssl_verify:
            return fn(*args, **kwargs)
        with _VSAN_SSL_CONTEXT_LOCK:
            previous_context = ssl._create_default_https_context  # noqa: SLF001 - keep vSAN subcalls aligned with ssl_no_verify.
            ssl._create_default_https_context = tls_policy.create_ssl_context  # noqa: SLF001
            try:
                return fn(*args, **kwargs)
            finally:
                ssl._create_default_https_context = previous_context  # noqa: SLF001

    def _walk_public_objects(self, value: Any, depth: int = 0, seen: set[int] | None = None) -> list[Any]:
        from pyVmomi.VmomiSupport import DataObject, ManagedObject

        if seen is None:
            seen = set()
        if value is None or depth > 5:
            return []
        if isinstance(value, (str, bytes, int, float, bool)):
            return []
        object_id = id(value)
        if object_id in seen:
            return []
        seen.add(object_id)
        items: list[Any] = []
        if isinstance(value, dict):
            iterable = value.values()
        elif isinstance(value, (list, tuple, set)):
            iterable = value
        else:
            items.append(value)
            if isinstance(value, ManagedObject):
                # A vSAN result contains vCenter references on a /vsanHealth
                # stub. Preserve the original reference (type, MOID and stub),
                # but do not resolve unrelated remote inventory through it.
                # Health and disk evidence lives in the returned DataObjects;
                # required inventory properties use the vCenter collector.
                return items
            if isinstance(value, DataObject):
                names = (prop.name for prop in type(value)._GetPropertyList())
            else:
                # Local record/test-double support. Do not evaluate arbitrary
                # descriptors as dir/getattr did for lazy SDK properties.
                names = vars(value).keys() if hasattr(value, "__dict__") else ()
            iterable = [
                getattr(value, name)
                for name in sorted(names)
                if not name.startswith("_") and name not in {"dynamicType", "dynamicProperty"}
            ]
            iterable = [attr for attr in iterable if not callable(attr)]
        for child in iterable:
            items.extend(self._walk_public_objects(child, depth + 1, seen))
        return items

    def _vsan_status_from_object(self, item: Any) -> str | None:
        from pyVmomi.VmomiSupport import ManagedObject

        if isinstance(item, ManagedObject):
            return None
        for name in (
            "health",
            "healthState",
            "status",
            "state",
            "result",
            "testHealth",
            "overallHealth",
            "complianceStatus",
            "operationalState",
            "diskState",
        ):
            value = getattr(item, name, None)
            text = self._string_status(value)
            if text:
                return text
        return None

    def _string_status(self, value: Any) -> str | None:
        from pyVmomi.VmomiSupport import ManagedObject

        if value is None:
            return None
        if isinstance(value, ManagedObject):
            return None
        for attr in ("key", "label", "value", "name"):
            nested = getattr(value, attr, None)
            if nested is not None and nested is not value:
                text = str(nested).strip()
                if text:
                    return text
        text = str(value).strip()
        return text or None

    def _is_vsan_bad_status(self, status: Any) -> bool:
        normalized = str(status or "").strip().casefold().replace(" ", "")
        if normalized in VSAN_HEALTH_OK_VALUES or normalized in VSAN_HEALTH_UNKNOWN_VALUES:
            return False
        return any(token in normalized for token in VSAN_HEALTH_BAD_TOKENS)

    def _is_vsan_disk_bad_status(self, status: Any) -> bool:
        normalized = str(status or "").strip().casefold().replace(" ", "")
        if normalized in VSAN_HEALTH_OK_VALUES or normalized in VSAN_HEALTH_UNKNOWN_VALUES:
            return False
        return normalized in VSAN_DISK_BAD_STATES or any(token in normalized for token in VSAN_HEALTH_BAD_TOKENS)

    def _first_text_attr(self, item: Any, names: tuple[str, ...], default: str = "") -> str:
        for name in names:
            value = getattr(item, name, None)
            if value is not None:
                text = str(value).strip()
                if text:
                    return text
        return default

    def _first_int_attr(self, item: Any, names: tuple[str, ...], default: int | None = None) -> int | None:
        for name in names:
            value = getattr(item, name, None)
            if value is None:
                continue
            try:
                return int(value)
            except (TypeError, ValueError):
                continue
        return default

    def _short_object_summary(self, item: Any) -> str:
        values: list[str] = []
        for name in ("description", "summary", "detail", "message", "health", "status", "state"):
            value = getattr(item, name, None)
            if value is None:
                continue
            text = str(value).strip()
            if text and text not in values:
                values.append(text)
        return "; ".join(values[:3])

    def _dedupe_issue_dicts(self, issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        seen: set[tuple[tuple[str, str], ...]] = set()
        for issue in issues:
            key = tuple(sorted((str(k), str(v)) for k, v in issue.items()))
            if key in seen:
                continue
            seen.add(key)
            result.append(issue)
        return result

    def _datastore_host_names(self, datastore: Any) -> list[str]:
        names: list[str] = []
        mounts = self._safe_sequence(self._safe_getattr(datastore, "host", [], context="datastore.host"), context="datastore.host") or []
        for mount in mounts:
            name = self._entity_name(self._safe_getattr(mount, "key", context="datastore.host[].key"))
            if name and name not in names:
                names.append(name)
        return names

    def _datastore_cluster_names(self, datastore: Any) -> list[str]:
        names: list[str] = []
        mounts = self._safe_sequence(self._safe_getattr(datastore, "host", [], context="datastore.host"), context="datastore.host") or []
        for mount in mounts:
            host = self._safe_getattr(mount, "key", context="datastore.host[].key")
            name = self._entity_name(self._safe_getattr(host, "parent", context="datastore.host[].key.parent"))
            if name and name not in names:
                names.append(name)
        return names

    def _datastore_is_vsan(self, datastore: Any, datastore_type: str) -> bool | None:
        summary_type = str(getattr(getattr(datastore, "summary", None), "type", "") or datastore_type or "")
        return None if not summary_type else summary_type.casefold() == "vsan"

    def _datastore_is_local(self, datastore: Any, datastore_type: str) -> bool | None:
        if self._datastore_is_vsan(datastore, datastore_type):
            return False
        normalized_type = datastore_type.casefold()
        if not normalized_type:
            return None
        if normalized_type not in LOCAL_DATASTORE_TYPES:
            return False
        mounts = self._datastore_mounts(datastore)
        return None if mounts is None else len(mounts) <= 1

    def _datastore_cross_cluster_shared(self, datastore: Any, datastore_type: str, cluster_names: list[str]) -> bool | None:
        if not datastore_type:
            return None
        if self._datastore_is_vsan(datastore, datastore_type):
            return False
        if datastore_type.casefold() in {"vsan", "vvolds"}:
            return False
        return len(cluster_names) > 1

    def _vm_datastore_profile(self, vm: Any) -> dict[str, Any]:
        datastore_names: list[str] = []
        local_datastore_names: list[str] = []
        datastores = getattr(vm, "datastore", None)
        if datastores is None:
            return {"datastore_names": None, "local_datastore_names": None, "vm_on_local_datastore": None}
        local_complete = True
        for datastore in datastores:
            summary = getattr(datastore, "summary", None)
            name = str(getattr(summary, "name", None) or self._entity_name(datastore))
            if name and name not in datastore_names:
                datastore_names.append(name)
            datastore_type = str(getattr(summary, "type", "") or "")
            is_local = self._datastore_is_local(datastore, datastore_type)
            if is_local is None:
                local_complete = False
            elif is_local and name and name not in local_datastore_names:
                local_datastore_names.append(name)
        return {
            "datastore_names": datastore_names,
            "local_datastore_names": local_datastore_names if local_complete else None,
            "vm_on_local_datastore": bool(local_datastore_names) if local_complete else None,
        }

    def _read_vcenter_guest_addresses(self, content: Any, about: Any) -> set[str]:
        if self._safe_getattr(about, "apiType", context="vcenter.apiType") == "HostAgent":
            return set()
        settings = self._safe_getattr(content, "setting", context="vcenter.setting")
        query = getattr(settings, "QueryOptions", None)
        fqdn = None
        if query is not None:
            options = self._safe_call(query, name="VirtualCenter.FQDN", context="vcenter.VirtualCenter.FQDN")
            for option in options or []:
                if str(getattr(option, "key", "")).casefold() == "virtualcenter.fqdn":
                    fqdn = getattr(option, "value", None)
                    break
        return {address for value in (self.host, fqdn) if (address := network_identity(value))}

    def _vm_guest_os_actual(self, guest: Any) -> str | None:
        value = getattr(guest, "guestFullName", None) if guest else None
        return str(value).strip() if value else None

    def _vm_guest_os_configured(self, config: Any) -> str | None:
        if config is None:
            return None
        value = getattr(config, "guestFullName", None) or getattr(config, "guestId", None)
        return str(value).strip() if value else None

    def _guest_os_mismatch(self, actual: str | None, configured: str | None, tools_running: bool | None) -> bool | None:
        if tools_running is not True:
            return None
        if not actual or not configured:
            return None
        return actual.casefold() != configured.casefold()

    def _bytes_to_gb(self, value: Any) -> float | None:
        if value is None:
            return None
        try:
            return round(float(value) / (1024 * 1024 * 1024), 2)
        except (TypeError, ValueError):
            return None

    def _resource_reservation(self, allocation: Any) -> int | None:
        if allocation is None:
            return None
        value = getattr(allocation, "reservation", None)
        return int(value) if value is not None else None

    def _resource_limit(self, allocation: Any) -> int | None:
        if allocation is None:
            return None
        value = getattr(allocation, "limit", None)
        return int(value) if value is not None else None

    def _vm_reservation_too_high(
        self,
        cpu_reservation_mhz: int | None,
        memory_reservation_mb: int | None,
        vcpu_count: int | None,
        memory_configured_mb: int | None,
    ) -> bool | None:
        if cpu_reservation_mhz is None or memory_reservation_mb is None or not vcpu_count or not memory_configured_mb:
            return None
        cpu_high = cpu_reservation_mhz >= vcpu_count * 2000
        memory_high = memory_reservation_mb >= memory_configured_mb * 0.5
        return cpu_high or memory_high

    def _hardware_version_number(self, version: Any) -> int | None:
        if not version:
            return None
        match = re.search(r"(\d+)$", str(version))
        return int(match.group(1)) if match else None

    def _snapshot_chain_depth(self, vm: Any) -> int | None:
        root_list = getattr(getattr(vm, "snapshot", None), "rootSnapshotList", None)
        if root_list is None:
            return 0

        def depth(nodes: list[Any]) -> int:
            if not nodes:
                return 0
            return max(1 + depth(getattr(node, "childSnapshotList", None) or []) for node in nodes)

        return depth(root_list or [])

    def _vm_disk_profile(self, vm: Any, vim: Any) -> dict[str, Any] | None:
        devices = self._vm_devices(vm)
        if devices is None:
            return None
        thin_count = 0
        nonpersistent_count = 0
        thin_complete = mode_complete = True
        modes: set[str] = set()
        for device in devices:
            if not isinstance(device, vim.vm.device.VirtualDisk):
                continue
            backing = getattr(device, "backing", None)
            thin = getattr(backing, "thinProvisioned", None) if backing else None
            mode = getattr(backing, "diskMode", None) if backing else None
            if thin is True:
                thin_count += 1
                modes.add("thin")
            elif thin is False:
                modes.add("thick")
            else:
                thin_complete = False
            if mode:
                modes.add(str(mode))
                if str(mode).lower() == "independent_nonpersistent":
                    nonpersistent_count += 1
            else:
                mode_complete = False
        return {
            "thin_disk_count": thin_count if thin_complete else None,
            "nonpersistent_disk_count": nonpersistent_count if mode_complete else None,
            "disk_provisioning_modes": sorted(modes) if thin_complete and mode_complete else None,
        }

    def _vmware_tools_install_state(self, guest: Any) -> tuple[bool | None, str | None]:
        if guest is None:
            return None, None
        status = (
            getattr(guest, "toolsVersionStatus2", None)
            or getattr(guest, "toolsStatus", None)
            or getattr(guest, "toolsRunningStatus", None)
        )
        if status is None:
            return None, None
        normalized = str(status)
        if normalized in {"guestToolsNotInstalled", "toolsNotInstalled"}:
            return False, normalized
        if normalized in {"guestToolsRunning", "guestToolsExecutingScripts"}:
            return True, normalized
        if normalized.startswith("guestTools") or normalized.startswith("tools"):
            return True, normalized
        return None, normalized

    def _numa_affinity(self, vm: Any) -> dict[str, Any]:
        config = getattr(vm, "config", None)
        affinity = getattr(config, "numaNodeAffinity", None) if config else None
        nodes = [str(node) for node in affinity or []] if affinity is not None else []
        if nodes:
            return {"configured": True, "nodes": nodes}
        extra_config = getattr(config, "extraConfig", None) if config else None
        for option in extra_config or []:
            key = str(getattr(option, "key", "") or "")
            if key.lower() == "numa.nodeaffinity":
                raw = str(getattr(option, "value", "") or "")
                nodes = [item.strip() for item in raw.split(",") if item.strip()]
                return {"configured": bool(nodes), "nodes": nodes}
        return {"configured": False, "nodes": []}

    def _needs_consolidation(self, runtime: Any) -> bool | None:
        if runtime is None:
            return None
        value = getattr(runtime, "consolidationNeeded", None)
        return bool(value) if value is not None else None

    def _invalid_network_count(self, vm: Any, vim: Any) -> int | None:
        devices = self._vm_devices(vm)
        if devices is None:
            return None
        count = 0
        network_device_seen = False
        for device in devices:
            if not isinstance(device, vim.vm.device.VirtualEthernetCard):
                continue
            network_device_seen = True
            backing = getattr(device, "backing", None)
            if backing is None:
                count += 1
                continue
            if hasattr(backing, "network") and getattr(backing, "network", None) is None:
                count += 1
        return count if network_device_seen else 0

    def _orphaned_or_inaccessible(self, vm: Any) -> bool | None:
        runtime = getattr(vm, "runtime", None)
        state = getattr(runtime, "connectionState", None) if runtime else None
        if state is None:
            summary = getattr(vm, "summary", None)
            summary_runtime = getattr(summary, "runtime", None) if summary else None
            state = getattr(summary_runtime, "connectionState", None) if summary_runtime else None
        if state is None:
            return None
        return str(state).lower() in {"orphaned", "inaccessible", "invalid"}

    def _passthrough_device_count(self, vm: Any, vim: Any) -> int | None:
        devices = self._vm_devices(vm)
        if devices is None:
            return None
        return sum(1 for device in devices if isinstance(device, vim.vm.device.VirtualPCIPassthrough))

    def _vm_iso_paths(self, devices: list[Any] | None, vim: Any) -> list[str] | None:
        if devices is None:
            return None
        paths: set[str] = set()
        for device in devices:
            if not isinstance(device, vim.vm.device.VirtualCdrom):
                continue
            connected = getattr(getattr(device, "connectable", None), "connected", None)
            if connected is None:
                return None
            if connected:
                backing = getattr(device, "backing", None)
                if backing is None:
                    return None
                file_name = getattr(backing, "fileName", None)
                if file_name:
                    paths.add(str(file_name).strip())
        return sorted(paths)

    def _vm_devices(self, vm: Any) -> list[Any] | None:
        config = getattr(vm, "config", None)
        hardware = getattr(config, "hardware", None) if config else None
        devices = getattr(hardware, "device", None) if hardware else None
        if devices is None:
            return None
        return list(devices or [])

    def _vm_resource_limit_present(self, cpu_limit_mhz: int | None, memory_limit_mb: int | None) -> bool | None:
        if cpu_limit_mhz is None or memory_limit_mb is None:
            return None
        return cpu_limit_mhz >= 0 or memory_limit_mb >= 0

    def _read_power_off_events(self, content, powered_off_ids, progress):
        if not powered_off_ids:
            return {}
        from pyVmomi import vim
        from vstacklens.collection.property_snapshot import SnapshotCancelledError

        manager = self._safe_getattr(content, "eventManager", None)
        if manager is None:
            return {}
        end = datetime.now(UTC)
        begin = end - timedelta(days=370)
        spec = vim.event.EventFilterSpec(
            eventTypeId=["VmPoweredOffEvent"],
            time=vim.event.EventFilterSpec.ByTime(beginTime=begin, endTime=end),
        )
        cursor = None
        latest = {}
        try:
            if self.cancel_requested():
                raise SnapshotCancelledError("关机事件读取已取消")
            cursor = manager.CreateCollectorForEvents(filter=spec)
            cursor.RewindCollector()
            while not self.cancel_requested():
                progress()
                events = cursor.ReadNextEvents(maxCount=500)
                if not events:
                    return latest
                for event in events:
                    if not isinstance(event, vim.event.VmPoweredOffEvent):
                        continue
                    vm = getattr(getattr(event, "vm", None), "vm", None)
                    key = str(getattr(vm, "_moId", "") or "")
                    time = getattr(event, "createdTime", None)
                    if key not in powered_off_ids or not isinstance(time, datetime):
                        continue
                    time = time if time.tzinfo else time.replace(tzinfo=UTC)
                    if begin <= time <= end and (key not in latest or latest[key] < time):
                        latest[key] = time
            raise SnapshotCancelledError("关机事件读取已取消")
        except SnapshotCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - a partial history does not establish the latest event.
            self._collection_diagnostics.append({
                "context": "vm_power_off_history", "status": self._exception_status(exc), "error_type": type(exc).__name__,
            })
            return {}
        finally:
            if cursor is not None:
                self._safe_call(cursor.DestroyCollector, context="vm_power_off_history.cleanup")

    def _powered_off_days(self, vm: Any, power_state: Any) -> int | None:
        if not power_state:
            return None
        if power_state != "poweredOff":
            return 0
        event_time = self._power_off_events.get(str(getattr(vm, '_moId', '') or ''))
        if event_time is None:
            return None
        return max(0, (datetime.now(UTC) - event_time.astimezone(UTC)).days)

    def _sum_optional_counts(self, *values: int | None) -> int | None:
        if any(value is None for value in values):
            return None
        return sum(int(value or 0) for value in values)

    def _snapshot_age_days_max(self, vm: Any) -> int:
        root_list = getattr(getattr(vm, "snapshot", None), "rootSnapshotList", None) or []
        create_times: list[datetime] = []

        def walk(nodes: list[Any]) -> None:
            for node in nodes:
                created = getattr(node, "createTime", None)
                if isinstance(created, datetime):
                    create_times.append(created)
                walk(getattr(node, "childSnapshotList", None) or [])

        walk(root_list)
        if not create_times:
            return 0
        now = datetime.now(UTC)
        ages = []
        for created in create_times:
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            ages.append(max(0, (now - created.astimezone(UTC)).days))
        return max(ages) if ages else 0

    def _snapshot_details(self, vm: Any) -> list[dict[str, Any]]:
        """Preserve snapshot name/createTime evidence for customer reports."""

        root_list = getattr(getattr(vm, "snapshot", None), "rootSnapshotList", None) or []
        details: list[dict[str, Any]] = []

        def walk(nodes: list[Any], parent: str = "") -> None:
            for node in nodes:
                created = getattr(node, "createTime", None)
                created_text = created.isoformat() if isinstance(created, datetime) else str(created or "")
                name = str(getattr(node, "name", "") or "")
                details.append({
                    "name": name,
                    "create_time": created_text,
                    "parent": parent,
                })
                walk(getattr(node, "childSnapshotList", None) or [], name)

        walk(root_list)
        return details

    @staticmethod
    def _observed_alarm_count(observed: int, unread: int | None) -> int | None:
        return observed if observed or unread == 0 else None

    def _read_active_alarm_rows(self, content: Any) -> _AlarmRead:
        return self._safe_call(self._active_alarm_rows, content, default=_AlarmRead(None, None), context="alarm.root.triggeredAlarmState")

    def _active_alarm_rows(self, content: Any) -> _AlarmRead:
        states = getattr(getattr(content, "rootFolder", None), "triggeredAlarmState", None)
        if states is None:
            return _AlarmRead(None, None)
        if self._metrics is not None:
            self._metrics.count("object_count", len(states))
        active = {}
        unread = 0
        for state in states:
            try:
                status = str(getattr(state, "overallStatus", "") or "").rsplit(".", 1)[-1].lower()
                if status in {"green", "gray"}:
                    continue
                acknowledged = getattr(state, "acknowledged", None) is True
                alarm, entity = getattr(state, "alarm", None), getattr(state, "entity", None)
                alarm_id, entity_id = getattr(alarm, "_moId", None), getattr(entity, "_moId", None)
                if acknowledged and not (alarm_id and entity_id):
                    continue
                if not alarm_id or not entity_id:
                    raise ValueError("告警或对象标识缺失")
                if not acknowledged and status not in {"red", "yellow"}:
                    raise ValueError("告警颜色无法识别")
            except Exception as exc:  # noqa: BLE001 - isolate a single unreadable alarm state.
                unread += 1
                self._record_collection_warning("alarm.details.state", exc)
                continue
            key = (str(alarm_id), str(entity_id))
            if acknowledged:
                active[key] = None
            elif key not in active or (active[key] is not None and status == "red"):
                active[key] = (status, alarm, entity)

        rows = []
        for (alarm_id, entity_id), value in active.items():
            if value is None:
                continue
            status, alarm, entity = value
            info = self._safe_getattr(alarm, "info", context="alarm.details.alarm.info")
            alarm_name = getattr(info, "name", None) or self._safe_getattr(alarm, "name", context="alarm.details.alarm.name")
            entity_name = self._safe_getattr(entity, "name", context="alarm.details.entity.name")
            rows.append((entity_id, {
                "alarm_name": str(alarm_name or "未命名告警"),
                "entity_name": str(entity_name or "告警对象资料不足"),
                "status": "红色" if status == "red" else "黄色",
                "acknowledged": False,
                "alarm_id": alarm_id,
                "entity_id": entity_id,
            }))
        return _AlarmRead(rows, unread)

    def _normalize_lockdown_mode(self, value: Any) -> str | None:
        if value is None:
            return None
        raw = str(value)
        if raw in {"disabled", "lockdownDisabled"}:
            return "disabled"
        if raw in {"lockdownNormal", "normal"}:
            return "lockdownNormal"
        if raw in {"lockdownStrict", "strict"}:
            return "lockdownStrict"
        return raw

    def _vcenter_license_fields(self, content: Any) -> dict[str, Any]:
        try:
            instance_uuid = str(getattr(getattr(content, "about", None), "instanceUuid", "") or "")
        except Exception as exc:
            state = query_entity_license(None, "", "vCenter", "", now=datetime.now(UTC))
            state.update(query_status="permission_denied" if isinstance(exc, PermissionError) or "NoPermission" in type(exc).__name__ else "read_failed",
                         error_type=type(exc).__name__, reason="vCenter 实体身份读取失败，不能查询分配", expiration_state="read_failed")
            self._record_license_diagnostic(state)
            return license_fields(state)
        state = query_entity_license(content, instance_uuid, "vCenter", instance_uuid, now=datetime.now(UTC))
        self._record_license_diagnostic(state)
        return license_fields(state)

    def _record_license_diagnostic(self, state: dict[str, Any]) -> None:
        if state.get("query_status") == "success" and state.get("expiration_state") in {"dated", "perpetual", "not_assigned"}:
            return
        details = {"context": "license." + str(state.get("entity_id") or "identity"),
                   "status": state.get("query_status") if state.get("query_status") != "success" else state.get("expiration_state"),
                   "error_type": state.get("error_type") or "LicenseEvidenceInsufficient",
                   "message": state.get("reason"), "degraded": True}
        # Preserve the fault class and affected field, never the fault body/licenseKey.
        self._collection_diagnostics.append(dict(details))
        if details not in self._collection_warnings and len(self._collection_warnings) < 200:
            self._collection_warnings.append(dict(details))

    def _license_days_remaining(self, content: Any) -> int | None:
        """Compatibility scalar, derived only from the target's actual assignment."""
        return self._vcenter_license_fields(content)["license_days_remaining"]

    def _host_license_assignments(self, content: Any, hosts: list[Any]) -> dict[str, dict[str, Any]]:
        identity_error = None
        try:
            instance_uuid = str(getattr(getattr(content, "about", None), "instanceUuid", "") or "")
        except Exception as exc:
            instance_uuid = ""
            identity_error = exc
        result = {}
        for host in hosts:
            if self.cancel_requested():
                break
            moid = str(getattr(host, "_moId", "") or "")
            state = query_entity_license(content, moid, "HostSystem", instance_uuid, now=datetime.now(UTC))
            if identity_error is not None:
                state.update(query_status="permission_denied" if isinstance(identity_error, PermissionError) or "NoPermission" in type(identity_error).__name__ else "read_failed",
                             error_type=type(identity_error).__name__, reason="vCenter 实体身份读取失败，不能核对主机分配", expiration_state="read_failed")
            self._record_license_diagnostic(state)
            value = license_fields(state, host=True)
            if state["assignment_status"] == "unknown":
                fallback = self._host_license_from_config(host)
                for key in ("host_license_required_product_name", "host_license_required_product_version"):
                    value[key] = fallback.get(key)
                # Required product metadata is not the actually assigned license name/version.
            result[moid] = value
        return result

    def _host_license_from_config(self, host: Any) -> dict[str, Any]:
        state = {
            "schema": "entity-license-v1", "entity_id": str(getattr(host, "_moId", "") or ""),
            "assignment_status": "unknown", "assigned": None, "expiration_state": "unknown",
            "reason": "仅有主机产品信息，不能确认授权分配与到期状态",
            "source": "HostSystem.config.product", "query_status": "not_queried",
        }
        try:
            product = getattr(getattr(host, "config", None), "product", None)
            state["required_product_name"] = getattr(product, "licenseProductName", None) if product else None
            state["required_product_version"] = getattr(product, "licenseProductVersion", None) if product else None
        except Exception as exc:
            state.update(reason="主机产品字段读取失败", error_type=type(exc).__name__, expiration_state="read_failed")
        result = license_fields(state, host=True)
        result["host_license_required_product_name"] = state.get("required_product_name")
        result["host_license_required_product_version"] = state.get("required_product_version")
        return result

    def _license_info_to_host_fields(self, license_info: Any, probe_status: str) -> dict[str, Any]:
        """An unbound LicenseInfo is not proof that this host has that license."""
        state = {"schema": "entity-license-v1", "assignment_status": "unknown", "assigned": None,
                 "expiration_state": "unknown", "reason": probe_status + "；缺少目标实体分配关系",
                 "source": "unbound LicenseInfo", "query_status": "not_queried"}
        try:
            state["unbound_name"] = getattr(license_info, "name", None) if license_info is not None else None
            state["unbound_edition"] = getattr(license_info, "editionKey", None) if license_info is not None else None
        except Exception as exc:
            state.update(error_type=type(exc).__name__, reason="许可证字段读取失败，且缺少目标实体分配关系")
        result = license_fields(state, host=True)
        result["host_license_unbound_name"] = state.get("unbound_name")
        result["host_license_unbound_edition"] = state.get("unbound_edition")
        return result

    def _license_property(self, license_info: Any, keys: set[str]) -> Any:
        try:
            for prop in getattr(license_info, "properties", []) or []:
                key = str(getattr(prop, "key", "") or "").lower()
                if key in keys:
                    return getattr(prop, "value", None)
        except Exception as exc:  # noqa: BLE001 - restricted license metadata must remain unknown.
            self._record_collection_warning("license.properties", exc)
        return None

    def _license_edition_from_text(self, value: str) -> str:
        text = value.lower()
        for edition in ("enterprise plus", "enterprise", "standard", "essentials plus", "essentials", "evaluation"):
            if edition in text:
                return edition.title()
        return value

    def _extract_license_expiration(self, license_info: Any) -> datetime | None:
        return self._license_expiration_state(license_info)[0]

    def _license_expiration_state(self, license_info: Any) -> tuple[datetime | None, bool]:
        state = expiration_state(license_info)
        if state["state"] == "dated":
            return datetime.fromisoformat(state["expiration_at"]), False
        return None, state["state"] == "perpetual"

    def _certificate_days_remaining(self) -> int | None:
        self._vcenter_certificate_info = self._tls_certificate_info(self.host, self.port, timeout=10, target_label='vCenter')
        return self._vcenter_certificate_info.get('days_remaining')

    def _parse_datetime(self, value: Any) -> datetime | None:
        if isinstance(value, datetime):
            return value
        if not value:
            return None
        text = str(value)
        formats = [
            "%b %d %H:%M:%S %Y %Z",
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S",
        ]
        for fmt in formats:
            try:
                parsed = datetime.strptime(text, fmt)
                return parsed.replace(tzinfo=UTC)
            except ValueError:
                continue
        return None

    def _permission_inputs(self, content: Any):
        if self._permission_cache is not None:
            return self._permission_cache
        try:
            authorization = getattr(content, "authorizationManager", None)
            roles = getattr(authorization, "roleList", None)
            permissions = authorization.RetrieveAllPermissions() if roles is not None else None
        except Exception:  # noqa: BLE001 - permission inventory may be restricted
            roles, permissions = None, None
        if self._metrics is not None:
            self._permission_cache = (roles, permissions)
            self._metrics.count("object_count", len(permissions or []))
        return roles, permissions

    def _vcenter_admin_principals(self, content: Any) -> list[str] | None:
        roles, permissions = self._permission_inputs(content)
        if roles is None or permissions is None:
            return None
        admin_role_ids = {
            int(getattr(role, "roleId"))
            for role in roles
            if str(getattr(role, "name", "")).lower() in {"admin", "administrator", "administrators"}
            or int(getattr(role, "roleId", 0)) == -1
        }
        principals = {
            str(getattr(permission, "principal", ""))
            for permission in permissions
            if getattr(permission, "roleId", None) in admin_role_ids and getattr(permission, "principal", None)
        }
        return sorted(principals)

    def _role_permission_inheritance_issues(self, content: Any) -> list[dict[str, str]] | None:
        roles, permissions = self._permission_inputs(content)
        if roles is None or permissions is None:
            return None
        role_names = {int(getattr(role, "roleId")): str(getattr(role, "name", "")) for role in roles}
        inherited = []
        for permission in permissions:
            role_id = getattr(permission, "roleId", None)
            role_name = role_names.get(int(role_id), "") if role_id is not None else ""
            if role_id != -1 and role_name.lower() not in {"admin", "administrator", "administrators"}:
                continue
            propagate = getattr(permission, "propagate", None)
            if propagate is None:
                return None
            if propagate and (principal := str(getattr(permission, "principal", "") or "")):
                inherited.append((principal, role_name or "Administrator", getattr(permission, "entity", None)))
        from pyVmomi import vim
        from vstacklens.collection.property_snapshot import PropertySnapshot

        snapshot = getattr(self._service_instance, "_stub", None)
        if isinstance(snapshot, PropertySnapshot):
            entities = [entity for _, _, entity in inherited if isinstance(entity, vim.ManagedEntity)]
            if len(entities) > 1:
                snapshot.prefetch(content.propertyCollector, entities, paths_by_type={vim.ManagedEntity: ("name",)})
        return [
            {"principal": principal, "role": role,
             "entity": str(getattr(entity, "name", None) or getattr(entity, "_moId", "") or "root")}
            for principal, role, entity in inherited
        ]

    def _task_backlog(self, content: Any) -> tuple[list[dict[str, str]] | None, int | None]:
        task_manager = getattr(content, "taskManager", None)
        tasks = getattr(task_manager, "recentTask", None)
        if tasks is None:
            return None, None
        if self._metrics is not None:
            self._metrics.count("object_count", len(tasks))
        backlog: list[dict[str, str]] = []
        unread = 0
        for index, task in enumerate(tasks, start=1):
            try:
                info = task.info
                state = str(getattr(info, "state", "") or "")
                if state in {"success", "error"}:
                    continue
                if state not in {"queued", "running"}:
                    raise ValueError("任务状态缺失或无法识别")
            except Exception as exc:  # noqa: BLE001 - one unsupported reference must not hide other tasks
                self._record_collection_warning(f"该条任务无法解析（第 {index} 条）", exc)
                unread += 1
                continue
            description = self._safe_getattr(info, "description", context="vcenter.task.description")
            message = self._safe_getattr(description, "message", context="vcenter.task.description.message")
            name = message or self._safe_getattr(info, "name", context="vcenter.task.name")
            entity = self._safe_getattr(info, "entityName", context="vcenter.task.entityName")
            backlog.append({"name": str(name or "任务"), "state": state, "entity": str(entity or "")})
        return backlog, unread


class _PerformanceSampler:
    DATASTORE_LATENCY_COUNTERS = {
        "datastore.totalReadLatency.average": "读取",
        "datastore.totalWriteLatency.average": "写入",
    }
    METRIC_COUNTERS = {
        "cluster_cpu_usage_avg": ["cpu.usage.average"],
        "cpu_usage_avg": ["cpu.usage.average"],
        "memory_usage_avg": ["mem.usage.average"],
        "cpu_ready_percent": ["cpu.ready.summation"],
        "swap_or_balloon_mb": ["mem.swapped.average", "mem.vmmemctl.average"],
        "pnic_error_count": [
            "net.errorsRx.summation",
            "net.errorsTx.summation",
            "net.droppedRx.summation",
            "net.droppedTx.summation",
        ],
    }

    def __init__(self, content: Any, plan: CollectionPlan, *, metrics: CollectionMetrics | None = None) -> None:
        self.metrics = metrics
        self.perf_manager = getattr(content, "perfManager", None)
        self.plan = plan
        self.counter_ids = self._build_counter_ids()
        self._datastore_latency_end: datetime | None = None
        self._datastore_latency_by_host: dict[str, dict[str, tuple[float, str]]] = {}
        self._queried_entities = set()
        self._sample_cache = {}

    @staticmethod
    def _perf_entity_key(entity):
        moid = getattr(entity, "_moId", None)
        return type(entity), moid if moid else id(entity), getattr(entity, "_serverGuid", None)

    def _metric_counter_ids(self, metric):
        return [self.counter_ids[name] for name in self.METRIC_COUNTERS.get(metric, ()) if name in self.counter_ids]

    def _metric_samples(self, entity, metric, counter_ids, window):
        key = (self._perf_entity_key(entity), metric)
        cache = getattr(self, "_sample_cache", None)
        if cache is not None and key in cache:
            return cache[key]
        if metric == "cpu_ready_percent":
            samples = self._query(entity, counter_ids, window, instance="")
        else:
            samples = self._query(entity, counter_ids, window)
        if cache is not None and metric == "pnic_error_count":
            cache[key] = samples
        return samples

    def preload(self, clusters, hosts, vms, cancelled, progress, *, report_count=None):
        if self.perf_manager is None:
            if report_count:
                report_count(0, 0)
            return
        from pyVmomi import vim
        from pyVmomi.VmomiSupport import ManagedObject

        targets = (
            ("cluster_cpu_usage_avg", clusters), ("cpu_usage_avg", hosts),
            ("memory_usage_avg", hosts), ("pnic_error_count", hosts),
            ("cpu_ready_percent", vms), ("swap_or_balloon_mb", vms),
        )
        work = []
        for metric, candidates in targets:
            entities = [item for item in candidates if isinstance(item, ManagedObject)]
            counter_ids = self._metric_counter_ids(metric)
            if entities and counter_ids:
                work.append((metric, entities, counter_ids))
        total = sum(len(entities) for _, entities, _ in work)
        completed = 0
        if report_count:
            report_count(completed, total)
        end = datetime.now(UTC)
        for metric, entities, counter_ids in work:
            window, _ = self._sampling(metric)
            start = end - timedelta(minutes=window)

            def specs(items, instance):
                return [
                    vim.PerformanceManager.QuerySpec(
                        entity=entity, startTime=start, endTime=end, intervalId=300,
                        metricId=[vim.PerformanceManager.MetricId(counterId=key, instance=instance) for key in counter_ids],
                    )
                    for entity in items
                ]

            fallback = []
            strict = "" if metric == "cpu_ready_percent" else None
            for spec, response in self._batch_results(specs(entities, ""), cancelled, progress):
                key = (self._perf_entity_key(spec.entity), metric)
                self._sample_cache[key] = list(self._spec_samples(spec, response, strict))
                if strict is None and not self._sample_cache[key]:
                    fallback.append(spec.entity)
                else:
                    completed += 1
                    if report_count and (completed % 10 == 0 or completed == total):
                        report_count(completed, total)
            for spec, response in self._batch_results(specs(fallback, "*"), cancelled, progress):
                key = (self._perf_entity_key(spec.entity), metric)
                self._sample_cache[key] = list(self._spec_samples(spec, response, None))
                completed += 1
                if report_count and (completed % 10 == 0 or completed == total):
                    report_count(completed, total)

    def _batch_results(self, specs, cancelled, progress):
        for offset in range(0, len(specs), 75):
            yield from self._read_batch(specs[offset:offset + 75], cancelled, progress)

    def _read_batch(self, specs, cancelled, progress):
        from vstacklens.collection.property_snapshot import SnapshotCancelledError

        if cancelled():
            raise SnapshotCancelledError("批量性能读取已取消")
        progress()
        try:
            response = self._request_perf(specs) or []
        except SnapshotCancelledError:
            raise
        except Exception:
            if len(specs) == 1:
                yield specs[0], []
            else:
                middle = len(specs) // 2
                yield from self._read_batch(specs[:middle], cancelled, progress)
                yield from self._read_batch(specs[middle:], cancelled, progress)
            return
        if len(specs) == 1:
            yield specs[0], response
            return
        rows = {}
        for item in response:
            entity = getattr(item, "entity", None)
            if entity is not None:
                rows.setdefault(self._perf_entity_key(entity), []).append(item)
        if response and not rows:
            # A reply without identities can only be used for one request.
            middle = len(specs) // 2
            yield from self._read_batch(specs[:middle], cancelled, progress)
            yield from self._read_batch(specs[middle:], cancelled, progress)
            return
        for spec in specs:
            yield spec, rows.get(self._perf_entity_key(spec.entity), [])

    def _spec_samples(self, spec, response, required_instance):
        for value, interval, name, _, _ in self._decode_perf_samples(
            response, spec.metricId, spec.startTime, spec.endTime, required_instance=required_instance,
        ):
            yield value, interval, name

    def metric(self, entity: Any, canonical_metric: str, *, vcpu_count: int | None = None) -> float | None:
        if self.perf_manager is None:
            return None
        counter_ids = self._metric_counter_ids(canonical_metric)
        if not counter_ids:
            return None
        window_minutes, minimum_samples = self._sampling(canonical_metric)
        if canonical_metric == "cpu_ready_percent":
            if not isinstance(vcpu_count, int) or isinstance(vcpu_count, bool) or vcpu_count <= 0:
                return None
            values = self._metric_samples(entity, canonical_metric, counter_ids, window_minutes)
            if len(values) < minimum_samples:
                return None
            normalized = [self._cpu_ready_percent(value, interval, vcpu_count) for value, interval, _ in values]
            return self._round_or_none(normalized)
        values = self._metric_samples(entity, canonical_metric, counter_ids, window_minutes)
        if len(values) < minimum_samples:
            return None
        if canonical_metric == "swap_or_balloon_mb":
            return self._swap_or_balloon_mb(values)
        if canonical_metric == "pnic_error_count":
            return self._pnic_error_count(values)
        normalized = [self._normalize_percent(value) if self._is_percent_metric(name) else float(value) for value, _, name in values]
        return self._round_or_none(normalized)

    def datastore_latency(self, host: Any, instance: str) -> tuple[float, str] | None:
        key = str(host._moId)
        if key not in self._datastore_latency_by_host:
            cached: dict[str, tuple[float, str]] = {}
            self._datastore_latency_by_host[key] = cached
            cached.update(self._read_datastore_latencies(host))
        return self._datastore_latency_by_host[key].get(instance.casefold())

    def _read_datastore_latencies(self, host: Any) -> dict[str, tuple[float, str]]:
        from pyVmomi import vim

        counters = self.DATASTORE_LATENCY_COUNTERS
        if not counters.keys() <= self.counter_ids.keys():
            return {}
        metrics = [vim.PerformanceManager.MetricId(counterId=self.counter_ids[name], instance="*") for name in counters]
        if self._datastore_latency_end is None:
            self._datastore_latency_end = datetime.now(UTC)
        end = self._datastore_latency_end
        start = end - timedelta(minutes=60)
        by_instance: dict[str, dict[str, dict[datetime, float]]] = {}
        for value, interval, name, instance, timestamp in self._perf_samples(host, metrics, start, end, interval_id=20):
            if instance and interval == 20 and name in counters:
                by_instance.setdefault(instance.casefold(), {}).setdefault(name, {})[timestamp] = value
        latencies = {}
        for instance, series in by_instance.items():
            if all(len(series.get(name, ())) >= 45 for name in counters):
                averages = [(sum(samples.values()) / len(samples), counters[name]) for name, samples in series.items()]
                latencies[instance] = max(averages, key=lambda item: item[0])
        return latencies

    def metric_detail(self, entity: Any, canonical_metric: str) -> list[dict[str, Any]]:
        if self.perf_manager is None or canonical_metric != "pnic_error_count":
            return []
        counter_ids = self._metric_counter_ids(canonical_metric)
        if not counter_ids:
            return []
        window_minutes, minimum_samples = self._sampling(canonical_metric)
        values = self._metric_samples(entity, canonical_metric, counter_ids, window_minutes)
        if len(values) < minimum_samples:
            return []
        by_counter: dict[str, float] = {}
        for value, _, counter_name in values:
            by_counter[counter_name] = by_counter.get(counter_name, 0.0) + max(0.0, float(value))
        return [
            {"counter": counter_name, "value": int(total) if float(total).is_integer() else round(total, 2)}
            for counter_name, total in sorted(by_counter.items())
            if total > 0
        ]

    def _build_counter_ids(self) -> dict[str, int]:
        if self.perf_manager is None:
            return {}
        counters = {}
        try:
            perf_counters = self.perf_manager.perfCounter
        except Exception:  # noqa: BLE001 - unavailable performance manager
            return {}
        for counter in perf_counters:
            group = getattr(getattr(counter, "groupInfo", None), "key", None)
            name = getattr(getattr(counter, "nameInfo", None), "key", None)
            rollup = getattr(counter, "rollupType", None)
            key = getattr(counter, "key", None)
            if group and name and rollup and key is not None:
                counters[f"{group}.{name}.{rollup}"] = key
        return counters

    def _sampling(self, canonical_metric: str) -> tuple[int, int]:
        for request in self.plan.performance_metrics:
            if request.metric == canonical_metric:
                return request.window_minutes, request.minimum_samples
        return 60, 3

    def _query(
        self, entity: Any, counter_ids: list[int], window_minutes: int, *,
        instance: str | None = None,
    ) -> list[tuple[float, int, str]]:
        from pyVmomi import vim

        end = datetime.now(UTC)
        start = end - timedelta(minutes=window_minutes)
        metrics = [vim.PerformanceManager.MetricId(counterId=counter_id, instance=instance or "") for counter_id in counter_ids]
        if instance is not None:
            return self._query_once(entity, metrics, start, end, required_instance=instance)
        results = self._query_once(entity, metrics, start, end)
        if not results:
            metrics = [vim.PerformanceManager.MetricId(counterId=counter_id, instance="*") for counter_id in counter_ids]
            results = self._query_once(entity, metrics, start, end)
        return results

    def _query_once(
        self, entity: Any, metrics: list[Any], start: datetime, end: datetime, *, required_instance: str | None = None,
    ) -> list[tuple[float, int, str]]:
        return [
            (value, interval, name)
            for value, interval, name, _, _ in self._perf_samples(entity, metrics, start, end, required_instance=required_instance)
        ]

    def _perf_samples(
        self, entity: Any, metrics: list[Any], start: datetime, end: datetime, *,
        interval_id: int = 300, required_instance: str | None = None,
    ) -> Iterator[tuple[float, int, str, str, datetime]]:
        from pyVmomi import vim

        spec = vim.PerformanceManager.QuerySpec(entity=entity, metricId=metrics, startTime=start, endTime=end, intervalId=interval_id)
        from vstacklens.collection.property_snapshot import SnapshotCancelledError

        try:
            entity_metrics = self._request_perf([spec])
        except SnapshotCancelledError:
            raise
        except Exception:  # noqa: BLE001 - unavailable metric should become data_quality missing
            return
        yield from self._decode_perf_samples(entity_metrics, metrics, start, end, required_instance=required_instance)

    def _request_perf(self, specs):
        telemetry = getattr(self, "metrics", None)
        if telemetry is None:
            return self.perf_manager.QueryPerf(querySpec=specs)
        with telemetry.phase("performance"):
            previous = len(self._queried_entities)
            self._queried_entities.update(self._perf_entity_key(spec.entity) for spec in specs)
            telemetry.count("object_count", len(self._queried_entities) - previous)
            telemetry.count("query_perf_calls")
            return self.perf_manager.QueryPerf(querySpec=specs)

    def _decode_perf_samples(
        self, entity_metrics, metrics, start, end, *, required_instance=None,
    ) -> Iterator[tuple[float, int, str, str, datetime]]:
        reverse_counter_ids = {value: key for key, value in self.counter_ids.items()}
        requested_ids = {metric.counterId for metric in metrics}
        for entity_metric in entity_metrics or []:
            sample_info = getattr(entity_metric, "sampleInfo", []) or []
            for series in getattr(entity_metric, "value", []) or []:
                series_values = list(getattr(series, "value", []) or [])
                series_id = getattr(series, "id", None)
                counter_id = getattr(series_id, "counterId", None)
                instance = getattr(series_id, "instance", "") or ""
                if required_instance is not None and (counter_id not in requested_ids or instance != required_instance):
                    continue
                counter_name = reverse_counter_ids.get(counter_id, "")
                for index, raw_value in enumerate(series_values):
                    # A value is meaningful only with its actual sample. Never
                    # invent a 300-second interval or convert missing values to 0.
                    if index >= len(sample_info):
                        continue
                    sample = sample_info[index]
                    interval = getattr(sample, "interval", None)
                    timestamp = getattr(sample, "timestamp", None)
                    if not isinstance(interval, int) or isinstance(interval, bool) or interval <= 0:
                        continue
                    if not isinstance(timestamp, datetime):
                        continue
                    try:
                        if not start < timestamp <= end:
                            continue
                    except TypeError:  # timezone information is unavailable
                        continue
                    if not isinstance(raw_value, (int, float)) or isinstance(raw_value, bool):
                        continue
                    value = float(raw_value)
                    if not math.isfinite(value) or value < 0:
                        continue
                    yield value, interval, counter_name, instance, timestamp

    def _is_percent_metric(self, counter_name: str) -> bool:
        return counter_name in {"cpu.usage.average", "mem.usage.average"}

    def _normalize_percent(self, value: float) -> float:
        # vSphere percent counters are fixed point: 100 means 1%, even at low load.
        return value / 100

    def _cpu_ready_percent(self, summation_ms: float, interval_seconds: int, vcpu_count: int) -> float:
        return summation_ms / (interval_seconds * 1000 * vcpu_count) * 100

    def _normalize_kb_to_mb(self, value: float) -> float:
        return value / 1024

    def _swap_or_balloon_mb(self, values: list[tuple[float, int, str]]) -> float | None:
        by_counter: dict[str, list[float]] = {}
        for value, _, counter_name in values:
            by_counter.setdefault(counter_name, []).append(self._normalize_kb_to_mb(value))
        counter_averages = [sum(counter_values) / len(counter_values) for counter_values in by_counter.values() if counter_values]
        if not counter_averages:
            return None
        return round(sum(counter_averages), 2)

    def _pnic_error_count(self, values: list[tuple[float, int, str]]) -> float | None:
        if not values:
            return None
        total = sum(max(0.0, float(value)) for value, _, _ in values)
        return int(total) if float(total).is_integer() else round(total, 2)

    def _round_or_none(self, values: list[float]) -> float | None:
        if not values:
            return None
        result = sum(values) / len(values)
        return round(result, 2)
