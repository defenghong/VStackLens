"""The sole SDK write boundary. Nothing connects until explicitly requested.

Fake SDK objects, refresh callbacks and a clock are injectable. The production
path never substitutes fake transitions for a failed readback.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
import time
import ipaddress
from urllib.parse import urlsplit

from pyVmomi import vim
import vsanapiutils

from vstacklens.collection.tls_policy import create_ssl_context
from ..model import Snapshot, clean, digest, now
from ..planning.planner import effective_switches, planned_vmks, service_roles, switch_values, portgroup_values, teaming_values
from ..readers.guard import query
from ..readers.live import Credentials, LiveReader, endpoint
from ..readers.certificates import read_certificate_fingerprint
from ..readers.normalize import base, cached_health, derived_health, field, groups, identifier, identity, license_info, plain, runtime
from .insurance import require_allowed, normalize_address
from .operations import Operation, OperationError, WHITELIST, UNDO_WHITELIST, TASK_TIMEOUTS
from .simulation import SimulatedEnvironment
from .progress_checks import membership_state
from .fingerprints import comparison_states
from .maintenance import MAINTENANCE_REQUIRED, require_maintenance, requires_maintenance
from ..read_status import EXECUTION_EVIDENCE, READ_FAILED, RETRY_DELAY_SECONDS, ReadFailure, read_issue, require_read


SDK_ALIAS = {
    "Folder.AddStandaloneHost_Task": "AddStandaloneHost",
    "HostSystem.EnterMaintenanceMode_Task": "EnterMaintenanceMode",
    "HostSystem.ExitMaintenanceMode_Task": "ExitMaintenanceMode",
    "HostDateTimeSystem.UpdateDateTimeConfig": "UpdateConfig",
    "HostServiceSystem.UpdateServicePolicy": "UpdatePolicy",
    "HostServiceSystem.StartService": "Start",
    "HostServiceSystem.StopService": "Stop",
    "DistributedVirtualSwitch.ReconfigureDvs_Task": "Reconfigure",
    "HostVirtualNicManager.SelectVnicForNicType": "SelectVnic",
    "ClusterComputeResource.MoveInto_Task": "MoveInto",
    "VsanVcClusterConfigSystem.VsanClusterReconfig": "ReconfigureEx",
    "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary": "QueryClusterHealthSummary",
    "ComputeResource.Destroy_Task": "Destroy",
}


def _dns_name(values):
    return {key: (values or {}).get(key) for key in ("hostname", "domain")}


def _frozen(value):
    """Compare native specs including secrets, but never emit their values."""
    if isinstance(value, vim.ManagedEntity) or hasattr(value, "_moId"):
        return {"type": type(value).__name__, "ref": identifier(value), "stub": id(getattr(value, "_stub", None))}
    if hasattr(value, "_GetPropertyList"):
        return {p.name: _frozen(getattr(value, p.name, None)) for p in value._GetPropertyList() if p.name not in ("dynamicType", "dynamicProperty")}
    if isinstance(value, dict):
        return {str(k): _frozen(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_frozen(v) for v in value]
    return value if value is None or isinstance(value, (str, int, float, bool)) else repr(value)


def _same(left, right):
    return digest(_frozen(left)) == digest(_frozen(right))


def _leaf_differences(current, recorded, path):
    if current == recorded:
        return []
    if isinstance(current, dict) and isinstance(recorded, dict):
        return [row for key in sorted(set(current) | set(recorded)) for row in _leaf_differences(current.get(key), recorded.get(key), f"{path}.{key}")]
    if isinstance(current, list) and isinstance(recorded, list):
        stable = next((k for k in ("device", "id", "name") if all(isinstance(v, dict) and k in v for v in current + recorded)), None)
        if stable:
            left, right = {v[stable]: v for v in current}, {v[stable]: v for v in recorded}
            return [row for key in sorted(set(left) | set(right)) for row in _leaf_differences(left.get(key), right.get(key), f"{path}[{key}]")]
    return [{"path": path, "current": current, "recorded_after": recorded}]


class LiveBackend:
    is_live = True
    fault = ""

    def __init__(self, credentials, snapshot: Snapshot, plan: dict, registry, *, new_password="", reader=None,
                 connector=None, disconnector=None, handles=None, refresh=None, clock=None, sleep=None,
                 timeouts=None, poll_interval=2.0):
        self.credentials, self.new_password = credentials, new_password
        self.registry = deepcopy(registry)
        self._snapshot = Snapshot.from_dict(snapshot.to_dict())
        self.initial = Snapshot.from_dict(snapshot.to_dict())
        self.plan = deepcopy(plan)
        self.scope = snapshot.get("new.identity", {}).get("uuid")
        self.new_id = snapshot.get("new.ownership", {}).get("inventory_host_id", "")
        self.reader = reader or LiveReader(credentials)
        self.connector, self.disconnector = connector, disconnector
        self.handles = dict(handles or {})
        self._injected_handles = handles is not None
        self._refresh_hook = refresh
        self.clock, self.sleep = clock or time.monotonic, sleep or time.sleep
        self.timeouts = {**TASK_TIMEOUTS, **(timeouts or {})}
        self.poll_interval = max(.01, float(poll_interval))
        self.log, self.external_events = [], []
        self.event_callback = lambda event: None
        self.pending_tasks = []
        self.health_retests = 0
        self.health_retest_verified = False
        self._health_requested_at = None
        self.created = {"vmks": [], "switches": [], "portgroups": [], "dvs": [], "registered": False}
        self._session_broken = False
        self._connected = bool(handles)
        self._undo_context = None
        self._detached = False
        self._last_refreshed = None
        self._scoped_readback = False
        self._secrets = tuple(v for v in (credentials.password, new_password) if v)
        if not self.scope or not snapshot.get("vc.about", {}).get("instance_uuid"):
            raise OperationError("LiveIdentityMissing", "缺少可靠 vCenter 或新主机 UUID，不能创建真实后端")
        if normalize_address(credentials.server) != normalize_address(snapshot.origin.get("vcenter", "")):
            raise OperationError("LiveEndpointMismatch", "连接地址与已核准快照地址不一致")
        require_allowed(snapshot, self.registry)

    def read(self):
        return Snapshot.from_dict(self._snapshot.to_dict())

    def _error(self, exc, message="真实调用失败，已停止；检查现场后显式重试"):
        if isinstance(exc, OperationError):
            if exc.task == "模拟任务":
                exc.task = "真实操作"
            if any(token in exc.raw.lower() for token in ("notauthenticated", "connection", "socket", "ssl")):
                self._session_broken = True
            return exc
        name = type(exc).__name__
        raw = clean(f"{name}: {getattr(exc, 'localizedMessage', None) or getattr(exc, 'msg', None) or str(exc)}", self._secrets)
        if isinstance(exc, (OSError, ConnectionError, TimeoutError)) or any(token in name.lower() for token in ("notauthenticated", "invalidlogin", "connection", "timeout", "socket", "ssl")):
            self._session_broken = True
            message = "会话过期或连接断开，已停在当前子步骤；不会自动重连，显式重试时先读现状"
        return OperationError(raw, message, name)

    def _connect(self):
        if self._session_broken:
            raise OperationError("LiveSessionStopped", "连接异常后禁止自动重连；请显式重试")
        require_allowed(self._snapshot, self.registry)
        if self._connected:
            self._check_server_identity()
            return
        if self.connector is None:
            from pyVim.connect import SmartConnect, Disconnect
            self.connector, self.disconnector = SmartConnect, self.disconnector or Disconnect
        try:
            si = self.connector(host=endpoint(self.credentials.server), user=self.credentials.username, pwd=self.credentials.password,
                                port=urlsplit(self.credentials.server if "://" in self.credentials.server else "https://" + self.credentials.server).port or 443,
                                sslContext=create_ssl_context(), httpConnectionTimeout=30)
            self.handles["si"] = si
            self.handles["content"] = query(si, "RetrieveContent")
            self._connected = True
            self._check_server_identity()
            self._locate()
            if self._detached:
                self._direct_host()
        except Exception as exc:
            raise self._error(exc)

    def _check_server_identity(self):
        actual = field(self.handles.get("content"), "about.instanceUuid")
        expected = self.initial.get("vc.about", {}).get("instance_uuid")
        if actual != expected:
            raise OperationError("LiveServerIdentityMismatch", "实际登录服务器 UUID 与执行保险／核准快照不一致")

    def _locate(self):
        content = self.handles["content"]
        self.handles["host"] = query(content.searchIndex, "FindByUuid", uuid=self.scope, vmSearch=False)
        view = query(content.viewManager, "CreateContainerView", content.rootFolder,
                     [vim.Datacenter, vim.ClusterComputeResource, vim.DistributedVirtualSwitch, vim.dvs.DistributedVirtualPortgroup], True)
        try:
            inventory = list(view.view)
        finally:
            query(view, "Destroy")
        self.handles["cluster"] = next((o for o in inventory if isinstance(o, vim.ClusterComputeResource) and identifier(o) == self.plan["target"]["id"]), None)
        dc = next((o for o in inventory if isinstance(o, vim.Datacenter) and identifier(o) == self.plan["target"]["datacenter_id"]), None)
        if dc is None or self.handles["cluster"] is None:
            raise OperationError("LiveTargetNotFound", "实际会话未找到核准的数据中心或集群")
        self.handles["folder"] = dc.hostFolder
        self.handles["dvs"] = {identifier(o): o for o in inventory if isinstance(o, vim.DistributedVirtualSwitch)}
        self.handles["pgs"] = [o for o in inventory if isinstance(o, vim.dvs.DistributedVirtualPortgroup)]
        self.handles["license"] = content.licenseManager.licenseAssignmentManager
        self.reader._si, self.reader._content, self.reader._inventory = self.handles["si"], content, inventory
        self.reader._dvs_indexes(self._snapshot)
        version = self._snapshot.origin.get("vsan_api_version") or self._snapshot.get("vc.vsan_version")
        if not version:
            raise OperationError("LiveVsanVersionMissing", "未取得已协商 vSAN API 版本，请先重新读取环境")
        self.handles["vsan"] = vsanapiutils.GetVsanVcMos(self.handles["si"]._stub, context=create_ssl_context(), version=version)

    def reconnect(self):
        """Explicit retry is the only path which clears a broken session."""
        if self._connected and not self._injected_handles and self.disconnector:
            try:
                self.disconnector(self.handles.get("si"))
            except Exception:
                pass
        self._connected = self._injected_handles
        self._session_broken = False
        self._connect()
        return self.refresh_before_step(self._last_refreshed or 1)

    def _native_host(self):
        host = self.handles.get("esxi_host") if self._detached else self.handles.get("host")
        if host is None:
            return None
        if field(host, "hardware.systemInfo.uuid") != self.scope:
            raise OperationError("LiveHostIdentityMismatch", "原生 HostSystem 不是核准的新主机")
        if not self._detached:
            self.new_id = identifier(host)
        return host

    def _direct_host(self):
        if self.handles.get("esxi_host") is not None:
            return self.handles["esxi_host"]
        if not self.new_password:
            raise OperationError("LiveDirectCredentialMissing", "移除前必须先建立新主机直连会话；root 密码只从本次内存提供")
        si = self.connector(host=endpoint(self.plan["new_host"]), user="root", pwd=self.new_password,
                            port=urlsplit(self.plan["new_host"] if "://" in self.plan["new_host"] else "https://" + self.plan["new_host"]).port or 443,
                            sslContext=create_ssl_context(), httpConnectionTimeout=30)
        content = query(si, "RetrieveContent")
        view = query(content.viewManager, "CreateContainerView", content.rootFolder, [vim.HostSystem], True)
        try:
            rows = list(view.view)
        finally:
            query(view, "Destroy")
        if len(rows) != 1 or field(rows[0], "hardware.systemInfo.uuid") != self.scope:
            if self.disconnector:
                self.disconnector(si)
            raise OperationError("LiveDirectIdentityMismatch", "直连主机 UUID 不匹配，禁止移除 vCenter 登记")
        self.handles.update(esxi_si=si, esxi_host=rows[0])
        return rows[0]

    def _read_network(self, snapshot, host):
        self.reader._si, self.reader._content = self.handles.get("si"), self.handles.get("content")
        self.reader._dvs_indexes(snapshot)
        require_read(snapshot)
        hints = self._read_evidence("new.neighbors", lambda: query(host.configManager.networkSystem, "QueryNetworkHint"))
        snapshot.put("new.network", self._read_evidence("new.network", lambda: self.reader._network(host, hints)),
                     "真实定点 HostSystem.config.network + QueryNetworkHint")

    def _read_times(self, snapshot, host):
        snapshot.put("new.time", self._read_evidence("new.time", lambda: plain(query(host.configManager.dateTimeSystem, "QueryDateTime"))),
                     "真实定点 QueryDateTime")
        snapshot.put("vc.time", self._read_evidence("vc.time", lambda: plain(query(self.handles["si"], "CurrentTime"))),
                     "真实定点 CurrentTime")

    def _read_assigned_license(self, host):
        assigned = [] if self._detached else query(self.handles["license"], "QueryAssignedLicenses", entityId=identifier(host))
        esxi = next((row.assignedLicense for row in assigned or [] if field(row, "entityId") == identifier(host)), None)
        return license_info(esxi)["id"] if esxi is not None else None

    def _refresh_native(self, step):
        if step == 15:
            return self._read_full_environment(focused=True)
        host = self._native_host()
        if host is None:
            host = query(self.handles["content"].searchIndex, "FindByUuid", uuid=self.scope, vmSearch=False)
            self.handles["host"] = host
        if host is None:
            # Before registration the already-read standalone snapshot is the
            # only data; step 2 still verifies its certificate and plan identity.
            return self._snapshot
        s = self.read()
        s.put("new.identity", self._read_evidence("new.identity", lambda: identity(host)), "真实定点 HostSystem identity")
        s.put("new.runtime", self._read_evidence("new.runtime", lambda: runtime(host)), "真实定点 HostSystem.runtime/config.lockdownMode/vm")
        s.put("new.base", self._read_evidence("new.base", lambda: base(host)), "真实定点 HostSystem.config.network/dateTimeInfo/service")
        self._read_network(s, host)
        self._read_times(s, host)
        s.put("new.vsan", self._read_evidence("new.vsan", lambda: self.reader._host_vsan(host)), "真实定点 QueryHostStatus")
        s.put("new.disk_groups", self._read_evidence("new.disk_groups", lambda: groups(field(host.config, "vsanHostConfig.storageInfo.diskMapping", []))),
              "真实定点 vSAN diskMapping")
        parent = host.parent
        own = deepcopy(s.get("new.ownership", {}))
        cluster_parent = isinstance(parent, vim.ClusterComputeResource)
        cluster_vm_count = sum(len(h.vm) for h in parent.host) if cluster_parent else len(host.vm)
        own.update(owner="none" if self._detached else "this", inventory_host_id="" if self._detached else identifier(host), cluster_id=identifier(parent) if cluster_parent else "",
                   location="target_cluster" if identifier(parent) == self.plan["target"]["id"] else "other_cluster" if cluster_parent and cluster_vm_count else "empty_cluster" if cluster_parent else "standalone", cluster_vm_count=cluster_vm_count,
                   fault_domain=field(host.config, "vsanHostConfig.faultDomainInfo.name", ""))
        assigned_license = self._read_evidence("new.esxi_license", lambda: self._read_assigned_license(host))
        if assigned_license is not None:
            own["esxi_license_id"] = assigned_license
        s.put("new.ownership", own, "真实定点 host.parent + QueryAssignedLicenses")
        if step in (10, 12):
            try:
                boot = plain(query(host.configManager.bootDeviceSystem, "QueryBootDevices"))
            except Exception as exc:
                if type(exc).__name__.lower() not in ("notsupported", "methodnotfound"):
                    raise
                boot = None
            def disks():
                return self.reader._disks(host, boot)

            s.put("new.disks", self._read_evidence("new.disks", disks), "真实定点 QueryDisksForVsan/RetrieveDiskPartitionInfo/QueryBootDevices")
        if step >= 11:
            settings = deepcopy(s.get("cluster.settings", {}))
            settings["fault_domains"] = self._fresh_fault_domains()
            s.put("cluster.settings", settings, "真实定点 cluster host faultDomainInfo，保留其他已读设置")
            s.put("cluster.host_ids", [identifier(h) for h in self.handles["cluster"].host], "真实定点 targetCluster.host")
            original_ids = set(self.initial.get("cluster.host_ids", []))
            for peer in self.handles["cluster"].host:
                if identifier(peer) in original_ids:
                    s.put(f"host.{identifier(peer)}.vsan", self.reader._host_vsan(peer), "第11步后逐节点 QueryHostStatus 成员收敛读回")
            if identifier(host) in s.get("cluster.host_ids", []):
                for key in ("identity", "runtime", "base", "network", "vsan", "disk_groups", "disks"):
                    if s.known("new." + key):
                        s.put("host." + identifier(host) + "." + key, s.get("new." + key), "真实新成员读回")
        if step == 13 and self.health_retests and not self.health_retest_verified:
            raw = query(self.handles["vsan"]["vsan-cluster-health-system"], "QueryClusterHealthSummary", cluster=self.handles["cluster"], fetchFromCache=True)
            for key, row in derived_health(raw).items():
                s.put("cluster." + key, row, "健康重测应答不确定后的只读缓存核实")
        return s

    def _read_evidence(self, key, callback):
        """Retry just the indicated read, independently of SDK writes."""
        try:
            return callback()
        except Exception:
            self.sleep(RETRY_DELAY_SECONDS)
        try:
            return callback()
        except Exception as exc:
            reason = clean(f"{type(exc).__name__}: {exc}", self._secrets)
            raise ReadFailure([read_issue(self._snapshot, key, reason)]) from None

    def _read_with_hook(self, number, *, full_read=False):
        previous = self._snapshot

        def fetch():
            fresh = self._refresh_hook(number, self.read())
            if not isinstance(fresh, Snapshot):
                raise ValueError("真实定点刷新未返回 Snapshot")
            require_read(fresh, EXECUTION_EVIDENCE, focused=not full_read, previous=previous)
            return fresh

        try:
            return fetch()
        except (ReadFailure, OSError):
            self.sleep(RETRY_DELAY_SECONDS)
            try:
                return fetch()
            except OSError as exc:
                reason = clean(f"{type(exc).__name__}: {exc}", self._secrets)
                raise ReadFailure([read_issue(self._snapshot, "new.connection", reason)]) from None

    def _read_full_environment(self, *, focused=False):
        reader = LiveReader(self.credentials, timeout=getattr(self.reader, "timeout", 15), sleep=self.sleep)
        fresh = reader.read(self.plan["target"]["id"], self.plan["new_host"], self.new_password)
        require_read(fresh, EXECUTION_EVIDENCE, focused=focused)
        return fresh

    def refresh_before_step(self, number, *, full_read=False):
        self._connect()
        self._last_refreshed = number
        previous = self._snapshot
        try:
            fresh = self._read_with_hook(number, full_read=full_read) if self._refresh_hook else self._refresh_native(number)
            if not isinstance(fresh, Snapshot):
                raise ValueError("真实定点刷新未返回 Snapshot")
            require_read(fresh, EXECUTION_EVIDENCE, focused=not full_read, previous=previous)
            if fresh.get("new.identity", {}).get("uuid") != self.scope or fresh.get("vc.about", {}).get("instance_uuid") != self.initial.get("vc.about", {}).get("instance_uuid") or fresh.get("cluster.identity", {}).get("id") != self.plan["target"]["id"]:
                raise OperationError("LiveReadbackIdentityMismatch", "读回身份与核准方案不一致")
            self._snapshot = fresh
            if self.health_retests and not self.health_retest_verified and self._health_requested_at:
                from ..checks.rules import dt
                generated, requested = dt(fresh.get("cluster.health", {}).get("generated_at")), dt(self._health_requested_at)
                if generated and requested and generated > requested:
                    self.health_retest_verified = True
            require_allowed(fresh, self.registry)
            return self.read()
        except ReadFailure:
            raise
        except Exception as exc:
            raise self._error(exc)

    def _readback_operation(self, op):
        """Poll only the affected properties for local writes with a known scope."""
        if self._refresh_hook or op.direction != "execute" or op.step not in (3, 4, 5, 6, 7, 8, 14):
            self.refresh_before_step(op.step)
            return False
        self._connect()
        host = self._native_host()  # verifies the actual hardware UUID
        if host is None:
            raise OperationError("LiveReadbackIdentityMismatch", "读回时无法取得本次新主机")
        snapshot = self.read()
        owner = snapshot.get("new.ownership", {})
        parent = host.parent
        cluster_id = identifier(parent) if isinstance(parent, vim.ClusterComputeResource) else ""
        if cluster_id != (owner.get("cluster_id") or "") or identifier(host) != owner.get("inventory_host_id"):
            raise OperationError("LiveReadbackIdentityMismatch", "局部读回时发现新主机归属变化")
        snapshot.put("new.runtime", self._read_evidence("new.runtime", lambda: runtime(host)), "真实定点新主机运行状态")
        if op.step in (4, 5):
            snapshot.put("new.base", self._read_evidence("new.base", lambda: base(host)), "真实定点 DNS／NTP／服务读回")
            if op.step == 5:
                self._read_times(snapshot, host)
        elif op.step == 6:
            assignment = self._read_evidence("new.esxi_license", lambda: self._read_assigned_license(host))
            snapshot.put("new.ownership", {**owner, "esxi_license_id": assignment},
                         "真实定点许可分配读回")
        elif op.step in (7, 8):
            self._read_network(snapshot, host)
        require_allowed(snapshot, self.registry)
        self._snapshot = snapshot
        return True

    def _policy(self, op):
        direction = getattr(op, "direction", "execute")
        table = UNDO_WHITELIST if direction == "undo" else WHITELIST if direction == "execute" else {}
        rule = table.get(op.method)
        if not rule or op.step not in rule[1] or op.target.get("type") != rule[0]:
            raise OperationError("LivePermissionDenied: method/type/step/direction", "真实写调用不在对应执行／撤销白名单")
        if direction == "execute":
            policy = SimulatedEnvironment(self.read(), self.plan)
            policy.health_retests = self.health_retests
            try:
                policy._guard(op)
            except OperationError as exc:
                raise OperationError(exc.raw.replace("Simulated", "Live"), exc.explanation.replace("模拟", "真实"), exc.task) from None
        elif self._undo_context is None or op.step != self._undo_context["step"]:
            raise OperationError("LivePermissionDenied: undo approval missing", "只能按已核对的本次撤销清单执行")
        elif (op.method, op.parameters, op.target) not in self._undo_context["operations"]:
            raise OperationError("LivePermissionDenied: undo operation differs", "撤销参数与刚核对的逐步撤销清单不一致")
        if op.target.get("host") != self.scope:
            raise OperationError("LivePermissionDenied: host scope", "禁止操作现有节点或其他主机")
        host = self._native_host()
        if op.step != 2 and host is None:
            raise OperationError("LiveHostNotRegistered", "尚未读到 vCenter 中的新主机")
        if host is not None and self._snapshot.get("new.runtime", {}).get("connection_state") != "connected":
            raise OperationError("LiveHostNotConnected", "新主机连接状态不正常，禁止继续真实写入")
        if direction == "undo" and (self._snapshot.get("new.ownership", {}).get("location") == "target_cluster" or self._snapshot.get("new.vsan", {}).get("member")):
            raise OperationError("LivePermissionDenied: joined vSAN", "已加入 vSAN，只生成移出风险清单，禁止自动撤销")
        if direction == "undo":
            network = self._snapshot.get("new.network", {})
            if op.method.endswith("RemoveVirtualNic"):
                row = next((v for v in network.get("vmks", []) if v.get("device") == op.parameters.get("device")), {})
                if op.parameters.get("device") not in self.created["vmks"] or "management" in row.get("roles", []):
                    raise OperationError("LivePermissionDenied: original or management vmk", "不能删除原有或管理 vmk")
            elif op.method.endswith("RemovePortGroup"):
                self._check_removable_pg(op.parameters["name"])
            elif op.method.endswith("RemoveVirtualSwitch"):
                name = op.parameters["name"]
                sw = next((v for v in network.get("switches", []) if v.get("name") == name), {})
                if name not in self.created["switches"] or sw.get("portgroups") or any(v.get("switch") == name for v in network.get("vmks", [])):
                    raise OperationError("LivePermissionDenied: switch still in use", "只允许删除本次创建且无端口组／vmk的交换机")
            elif op.method.endswith("ReconfigureDvs_Task"):
                sw_name = op.parameters.get("switch", {}).get("name")
                if op.target["id"] not in self.created["dvs"] or any(v.get("switch") == sw_name for v in network.get("vmks", [])):
                    raise OperationError("LivePermissionDenied: vDS still in use", "只移除本次加入且已无 vmk 的新主机成员")
            elif op.method.endswith("StopService") and Snapshot.from_dict(self._undo_context["before"]).get("new.base", {}).get("ntpd_running") is not False:
                raise OperationError("LivePermissionDenied: original ntpd running", "执行前 NTP 原本运行，不能停止")

    @staticmethod
    def _policy_spec(teaming):
        policy = vim.host.NetworkPolicy()
        if teaming:
            if not teaming.get("policy") or teaming.get("active") is None or teaming.get("standby") is None:
                raise OperationError("LiveIncompleteNetworkPlan", "网卡绑定策略或活动／备用列表未核实，不能猜测配置")
            order = vim.host.NetworkPolicy.NicOrderPolicy(activeNic=list(teaming.get("active") or []), standbyNic=list(teaming.get("standby") or []))
            policy.nicTeaming = vim.host.NetworkPolicy.NicTeamingPolicy(policy=teaming["policy"], nicOrder=order)
        return policy

    def _switch_spec(self, row):
        nics = [u.get("nic") for u in row.get("uplinks", []) if u.get("nic")]
        native = self._native_host()
        old = next((sw for sw in field(native.config, "network.vswitch", []) if sw.name == row.get("name")), None)
        previous = field(old, "spec")
        result = deepcopy(previous) if previous is not None else vim.host.VirtualSwitch.Specification(numPorts=128)
        result.mtu = int(row.get("mtu", 1500))
        result.bridge = vim.host.VirtualSwitch.BondBridge(nicDevice=nics) if nics else None
        policy = deepcopy(field(previous, "policy")) or vim.host.NetworkPolicy()
        policy.nicTeaming = self._policy_spec(teaming_values(row.get("teaming", {}), row)).nicTeaming
        result.policy = policy
        return result

    def _vds(self, op):
        choices = self.handles.get("dvs", {})
        obj = choices.get(op.target.get("id"))
        if obj is None:
            obj = next((o for o in choices.values() if identifier(o) == op.target.get("id") or getattr(o, "name", None) == op.target.get("id")), None)
        if obj is None:
            raise OperationError("LiveDvsMissing", "未读到规划 vDS 的原生对象")
        return obj

    def _license_key(self, license_id):
        licenses = self.handles.get("license_inventory") or self.handles["content"].licenseManager.licenses
        for row in licenses:
            if license_info(row)["id"] == license_id:
                key = row.licenseKey
                self._secrets += (key,)
                return key
        raise OperationError("LiveLicenseMissing", "选定许可已不在库存中，未调用分配方法")

    def _prepare(self, op):
        host, p, name = self._native_host(), op.parameters, op.method
        managers = field(host, "configManager")
        native = None
        kwargs = {}
        direction = getattr(op, "direction", "execute")
        if name == "Folder.AddStandaloneHost_Task":
            if not self.new_password:
                raise OperationError("LiveCandidateCredentialMissing", "本次内存未提供新主机 root 密码，禁止登记")
            direct = self._direct_host()
            if field(direct, "hardware.systemInfo.uuid") != self.scope:
                raise OperationError("LiveCandidateIdentityChanged", "登记前直连核对 UUID 与方案不符，禁止加入")
            fp = self.plan.get("certificate_thumbprint")
            evidence = self.plan.get("certificate_evidence", {})
            if not fp or evidence.get("sha1") != fp or endpoint(evidence.get("address", "")) != endpoint(self.plan["new_host"]):
                raise OperationError("LiveCertificateNotConfirmed", "缺少与新主机地址绑定的已确认 SHA-1 证书指纹")
            actual_certificate = self.handles.get("certificate") if self._injected_handles else read_certificate_fingerprint(self.plan["new_host"])
            if not actual_certificate or actual_certificate.get("sha1") != fp:
                raise OperationError("LiveCertificateChanged", "新主机证书指纹在确认后发生变化，必须重新确认")
            native = self.handles["folder"]
            kwargs = {"spec": vim.host.ConnectSpec(hostName=endpoint(self.plan["new_host"]), userName="root", password=self.new_password, sslThumbprint=fp, force=False), "addConnected": True}
        elif name in ("HostSystem.EnterMaintenanceMode_Task", "HostSystem.ExitMaintenanceMode_Task"):
            native, kwargs = host, {"timeout": int(self.timeouts["maintenance"])}
            if "Enter" in name:
                kwargs["evacuatePoweredOffVms"] = False
        elif name == "HostNetworkSystem.UpdateDnsConfig":
            row = p["base"]
            native = managers.networkSystem
            kwargs = {"config": vim.host.DnsConfig(dhcp=False, hostName=row.get("hostname", ""), domainName=row.get("domain", ""), address=list(row.get("dns_servers") or []), searchDomain=list(row.get("search_domains") or []))}
        elif name == "HostDateTimeSystem.UpdateDateTimeConfig":
            native, kwargs = managers.dateTimeSystem, {"config": vim.host.DateTimeConfig(ntpConfig=vim.host.NtpConfig(server=list(p["ntp_servers"])))}
        elif name.startswith("HostServiceSystem."):
            native, kwargs = managers.serviceSystem, {"id": "ntpd"}
            if p.get("service") != "ntpd":
                raise OperationError("LivePermissionDenied: service", "只允许 ntpd")
            if name.endswith("UpdateServicePolicy"):
                kwargs["policy"] = p["policy"]
        elif name == "LicenseAssignmentManager.UpdateAssignedLicense":
            native, kwargs = self.handles["license"], {"entity": identifier(host), "licenseKey": self._license_key(p["license_id"]), "entityDisplayName": host.name}
        elif name in ("HostNetworkSystem.AddVirtualSwitch", "HostNetworkSystem.UpdateVirtualSwitch"):
            native, kwargs = managers.networkSystem, {"vswitchName": p["switch"]["name"], "spec": self._switch_spec(p["switch"])}
        elif name in ("HostNetworkSystem.AddPortGroup", "HostNetworkSystem.UpdatePortGroup"):
            row = p["portgroup"]
            native = managers.networkSystem
            source_network = Snapshot.from_dict(self._undo_context["before"]).get("new.network", {}) if direction == "undo" and self._undo_context else self._snapshot.get("new.network", {})
            source_switch = next((s for s in source_network.get("switches", []) if s.get("name") == p["switch_name"]), {})
            kwargs = {"portgrp": vim.host.PortGroup.Specification(name=row["name"], vlanId=int(row.get("vlan", 0)), vswitchName=p["switch_name"], policy=self._policy_spec(teaming_values(row.get("teaming", {}), source_switch)))}
            if name.endswith("UpdatePortGroup"):
                kwargs["pgName"] = row["name"]
        elif name == "DistributedVirtualSwitch.ReconfigureDvs_Task":
            native = self._vds(op)
            remove = direction == "undo"
            if not remove and any(field(member, "config.host") == host for member in getattr(native.config, "host", []) or []):
                raise OperationError("LiveDvsMembershipConflict", "新主机已是该 vDS 成员；本批白名单仅允许 add，先读回核对，不发送 edit")
            mappings = [] if remove else p.get("switch", {}).get("uplinks", [])
            logical_names = list(field(native.config, "uplinkPortPolicy.uplinkPortName", []) or [])
            if not remove:
                if not logical_names or any(m.get("name") not in logical_names for m in mappings):
                    raise OperationError("LiveLogicalUplinkUnknown", "无法核实规划的逻辑上联名，不猜测绑定顺序")
                mappings = sorted(mappings, key=lambda row: logical_names.index(row["name"]))
            pnic_specs = []
            for mapping in mappings:
                uplink_groups = list(native.config.uplinkPortgroup or [])
                if len(uplink_groups) != 1:
                    raise OperationError("LiveUplinkPortgroupUnknown", "未取得唯一 vDS 上联端口组，不猜测或复用旧主机端口")
                # A previous member's uplinkPortKey belongs to that host. Add
                # uses the uplink PG and lets vCenter allocate NEW host ports;
                # readback must prove their logical names match the mapping.
                pnic_specs.append(vim.dvs.HostMember.PnicSpec(pnicDevice=mapping["nic"], uplinkPortgroupKey=uplink_groups[0].key))
            member = vim.dvs.HostMember.ConfigSpec(operation="remove" if remove else "add", host=host,
                    backing=None if remove else vim.dvs.HostMember.PnicBacking(pnicSpec=pnic_specs))
            kwargs = {"spec": vim.DistributedVirtualSwitch.ConfigSpec(configVersion=native.config.configVersion, host=[member])}
        elif name == "HostNetworkSystem.AddVirtualNic":
            row = p["vmk"]
            try:
                address = ipaddress.ip_interface(f"{row['ip']}/{row['mask']}")
                if address.version != 4 or not 576 <= int(row["mtu"]) <= 9000:
                    raise ValueError("unsupported address or MTU")
            except (KeyError, TypeError, ValueError):
                raise OperationError("LivePermissionDenied: invalid vmk spec", "vmk IP、掩码或 MTU 无效，未发送 SDK 调用") from None
            native = managers.networkSystem
            spec = vim.host.VirtualNic.Specification(ip=vim.host.IpConfig(dhcp=False, ipAddress=row["ip"], subnetMask=row["mask"]), mtu=int(row["mtu"]), netStackInstanceKey=row["tcpip_stack"])
            inherited = row.get("tcpip_stack") == "defaultTcpipStack" and any(v.get("gateway") == row.get("gateway") for v in self._snapshot.get("new.network", {}).get("vmks", []) if "management" in v.get("roles", []))
            if row.get("gateway") and not inherited:
                spec.ipRouteSpec = vim.host.VirtualNic.IpRouteSpec(ipRouteConfig=vim.host.IpRouteConfig(defaultGateway=row["gateway"]))
            portgroup = row.get("portgroup", "")
            if row.get("switch_type") == "vds":
                planned_switch = next((sw for sw in self.plan.get("network", {}).get("switches", []) if sw.get("name") == row.get("switch") and sw.get("type") == "vds"), {})
                dvs = self.handles.get("dvs", {}).get(planned_switch.get("id"))
                if dvs is None:
                    raise OperationError("LiveDvsMissing", "vmk 指定的 vDS 未与规划原生对象绑定")
                match = next((pg for pg in self.handles.get("pgs", []) if pg.name == portgroup and field(pg, "config.distributedVirtualSwitch.uuid") == dvs.uuid), None)
                if match is None:
                    raise OperationError("LivePortgroupMissing", "未找到规划 vDS 的端口组")
                spec.distributedVirtualPort = vim.dvs.PortConnection(switchUuid=match.config.distributedVirtualSwitch.uuid, portgroupKey=match.key)
                portgroup = ""
            kwargs = {"portgroup": portgroup, "nic": spec}
        elif name == "HostVirtualNicManager.SelectVnicForNicType":
            row = next((v for v in self._snapshot.get("new.network", {}).get("vmks", []) if v.get("ip") == p.get("ip")), None)
            if row is None or "management" in row.get("roles", []):
                raise OperationError("LiveVmkMissing", "未读到本次规划的非管理 vmk")
            native, kwargs = managers.virtualNicManager, {"nicType": p["role"], "device": row["device"]}
        elif name == "ClusterComputeResource.MoveInto_Task":
            if self._snapshot.get("new.runtime", {}).get("maintenance") is not True:
                raise OperationError("LiveMaintenanceRequired", "新主机未在维护模式，禁止移入集群")
            native, kwargs = self.handles["cluster"], {"host": [host]}
        elif name == "VsanVcClusterConfigSystem.VsanClusterReconfig":
            if self._snapshot.get("new.ownership", {}).get("location") != "target_cluster" or self._snapshot.get("new.runtime", {}).get("maintenance") is not True:
                raise OperationError("LiveFaultDomainPlacementUnsafe", "故障域设置仅限已移入目标集群且仍在维护模式的新主机")
            domain = p["fault_domain"]
            native = self.handles["vsan"]["vsan-cluster-config-system"]
            current = self._fresh_fault_domains()
            if domain not in {d["name"] for d in current}:
                raise OperationError("LiveFaultDomainMissing", "只能选择现有故障域，不能新建")
            refs = {identifier(h): h for h in self.handles["cluster"].host}
            specs = []
            for d in current:
                members = [refs[h] for h in d.get("hosts", []) if h != identifier(host)]
                if d["name"] == domain:
                    members.append(host)
                specs.append(vim.cluster.VsanFaultDomainSpec(name=d["name"], hosts=members))
            kwargs = {"cluster": self.handles["cluster"], "vsanReconfigSpec": vim.vsan.ReconfigSpec(modify=True, faultDomainsSpec=vim.cluster.VsanFaultDomainsConfigSpec(faultDomains=specs))}
        elif name == "VsanVcDiskManagementSystem.InitializeDiskMappings":
            if self._snapshot.get("new.ownership", {}).get("location") != "target_cluster" or self._snapshot.get("new.runtime", {}).get("maintenance") is not True:
                raise OperationError("LiveDiskGroupPlacementUnsafe", "只允许为目标集群中仍在维护模式的新主机建磁盘组")
            group = p["group"]
            native = self.handles["vsan"]["vsan-disk-management-system"]
            disks = {getattr(d, "canonicalName", ""): d for d in field(host.config, "storageDevice.scsiLun", [])}
            selected = [group["cache"], *group["capacity"]]
            rows = {d["id"]: d for d in self._snapshot.get("new.disks", [])}
            if any(key not in disks or rows.get(key, {}).get("eligible") is not True or any(rows[key].get(k) is not False for k in ("boot", "partitions", "vmfs", "claimed")) for key in selected):
                raise OperationError("LiveDiskEligibilityChanged", "选定磁盘资格变化，未发送建组请求")
            flash = self._snapshot.get("cluster.settings", {}).get("all_flash")
            if disks[group["cache"]].ssd is not True or flash is None or any(disks[key].ssd is not flash for key in group["capacity"]) or not 1 <= len(group["capacity"]) <= 7:
                raise OperationError("LiveDiskLayoutChanged", "当前原生磁盘 SSD/HDD 属性或缓存／容量盘布局不符，未发送建组请求")
            kwargs = {"spec": vim.vsan.host.DiskMappingCreationSpec(host=host, cacheDisks=[disks[group["cache"]]], capacityDisks=[disks[key] for key in group["capacity"]], creationType="allFlash" if self.plan.get("target", {}).get("all_flash", self._snapshot.get("cluster.settings", {}).get("all_flash")) else "hybrid")}
        elif name == "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary":
            native, kwargs = self.handles["vsan"]["vsan-cluster-health-system"], {"cluster": self.handles["cluster"], "fetchFromCache": False}
        elif name == "HostNetworkSystem.RemoveVirtualNic":
            native, kwargs = managers.networkSystem, {"device": p["device"]}
        elif name == "HostNetworkSystem.RemovePortGroup":
            native, kwargs = managers.networkSystem, {"pgName": p["name"]}
        elif name == "HostNetworkSystem.RemoveVirtualSwitch":
            native, kwargs = managers.networkSystem, {"vswitchName": p["name"]}
        elif name == "ComputeResource.Destroy_Task":
            self._direct_host()
            native = host.parent
            if not self.created["registered"] or not isinstance(native, vim.ComputeResource) or isinstance(native, vim.ClusterComputeResource) or list(native.host) != [host] or list(host.vm) or host.runtime.inMaintenanceMode is not True:
                raise OperationError("LiveUnsafeUnregister", "只能移除本次登记、无虚拟机且在维护模式的独立主机计算资源")
        else:
            raise OperationError("LivePermissionDenied: no SDK builder", "没有批准的真实调用构造器")
        return native, SDK_ALIAS.get(name, name.rsplit(".", 1)[-1]), kwargs

    def _check_write_maintenance(self, op):
        if requires_maintenance(op.step, op.direction):
            host = self._native_host()
            in_maintenance = self._read_evidence("new.runtime", lambda: host.runtime.inMaintenanceMode)
            require_maintenance(in_maintenance)

    def _gate(self, op, native, alias, kwargs):
        require_allowed(self._snapshot, self.registry)
        self._check_server_identity()
        self._policy(op)
        expected, expected_alias, expected_kwargs = self._prepare(op)
        if not _same(native, expected) or alias != expected_alias or not _same(kwargs, expected_kwargs):
            raise OperationError("LivePermissionDenied: native object or assembled spec", "原生目标或组装后的 SDK spec 超出已确认范围")
        method_info = type(native)._GetMethodInfo(alias)
        if method_info.wsdlName != op.method.rsplit(".", 1)[-1]:
            raise OperationError("LivePermissionDenied: SDK metadata mismatch", "原生对象方法不对应批准的 SOAP 方法")
        if op.method == "DistributedVirtualSwitch.ReconfigureDvs_Task":
            spec = kwargs["spec"]
            members = list(spec.host)
            direction = getattr(op, "direction", "execute")
            if len(members) != 1 or not _same(members[0].host, self._native_host()) or members[0].operation != ("remove" if direction == "undo" else "add") or spec.configVersion != native.config.configVersion:
                raise OperationError("LivePermissionDenied: vDS spec scope", "vDS spec 必须仅含新主机的一条成员变更及当前 configVersion")
            forbidden = {n["device"] for n in self._snapshot.get("new.network", {}).get("pnics", []) if n.get("management")}
            selected = {u["selected_nic"] for u in self.plan.get("network", {}).get("uplinks", []) if u.get("switch") == getattr(native, "name", "")}
            actual = {p.pnicDevice for p in field(members[0], "backing.pnicSpec", [])}
            if actual & forbidden or direction == "execute" and actual != selected:
                raise OperationError("LivePermissionDenied: management or unplanned vDS uplinks", "vDS 上联包含管理网卡或不是方案指定范围")
        self._check_write_maintenance(op)
        return True

    def _invoke(self, op, native, alias, kwargs):
        """Sole real SDK write exit; no SDK writer is called elsewhere."""
        self._gate(op, native, alias, kwargs)
        if op.method == "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary":
            requested_at = plain(query(self.handles["si"], "CurrentTime"))
            self.health_retests = 1
            self._health_requested_at = requested_at
            self.event_callback({"stage": "health_retest_reserved", "step": 13, "requested_at": self._health_requested_at})
            try:
                # Saving the reservation can take time. Check again just
                # before dispatching this one-time write.
                self._check_write_maintenance(op)
            except (OperationError, ReadFailure):
                self.health_retests = 0
                self._health_requested_at = None
                raise
        return getattr(native, alias)(**kwargs)

    def _timeout(self, op):
        key = "add_host" if op.step == 2 else "maintenance" if op.step in (3, 14) else "dvs" if op.method.startswith("DistributedVirtualSwitch.") else "move_host" if op.step == 11 else "disk_group" if op.step == 12 else "other"
        return float(self.timeouts[key])

    def _wait(self, result, op, entry):
        if not hasattr(result, "info"):
            return False
        if isinstance(result, vim.Task) and result._stub is not self.handles["si"]._stub:
            result = vim.Task(identifier(result), self.handles["si"]._stub)
        entry["task_id"] = identifier(result)
        pending = {"task_id": entry["task_id"], "operation": clean(asdict(op), self._secrets), "status": "running"}
        if not any(p["task_id"] == pending["task_id"] for p in self.pending_tasks):
            self.pending_tasks.append(pending)
        self.event_callback({"stage": "task_received", "entry": clean(deepcopy(entry), self._secrets)})
        deadline = self.clock() + self._timeout(op)
        last_status = None
        while True:
            info = result.info
            state = str(info.state)
            status = (state, getattr(info, "progress", None))
            if status != last_status:
                self.event_callback({"stage": "task_status", "task_id": entry["task_id"], "state": state, "progress": status[1], "step": op.step})
                last_status = status
            if state == "success":
                next(p for p in self.pending_tasks if p["task_id"] == entry["task_id"])["status"] = "completed"
                return False
            if state == "error":
                wrapped = info.error
                fault = getattr(wrapped, "fault", None) or wrapped
                raw = f"{type(fault).__name__}: {getattr(wrapped, 'localizedMessage', None) or getattr(fault, 'msg', None) or str(fault)}"
                next(p for p in self.pending_tasks if p["task_id"] == entry["task_id"])["status"] = "failed"
                raise OperationError(clean(raw, self._secrets), "vCenter 任务失败，已停止并保留现场", entry["task_id"])
            if self.clock() >= deadline:
                entry["task_timeout"] = True
                return True
            self.sleep(min(self.poll_interval, max(0, deadline - self.clock())))

    def _matched(self, op):
        s, p, name = self._snapshot, op.parameters, op.method
        if name == "Folder.AddStandaloneHost_Task":
            return s.get("new.ownership", {}).get("owner") == "this" and s.get("new.ownership", {}).get("location") == "standalone" and s.get("new.runtime", {}).get("connection_state") == "connected"
        if name in ("HostSystem.EnterMaintenanceMode_Task", "HostSystem.ExitMaintenanceMode_Task"):
            return s.get("new.runtime", {}).get("maintenance") is (name == "HostSystem.EnterMaintenanceMode_Task")
        if name == "HostNetworkSystem.UpdateDnsConfig":
            return all(s.get("new.base", {}).get(k) == v for k, v in p["base"].items())
        if name == "HostDateTimeSystem.UpdateDateTimeConfig":
            return s.get("new.base", {}).get("ntp_servers") == p["ntp_servers"]
        if name == "HostServiceSystem.UpdateServicePolicy":
            return s.get("new.base", {}).get("ntpd_policy") == p["policy"]
        if name in ("HostServiceSystem.StartService", "HostServiceSystem.StopService"):
            return s.get("new.base", {}).get("ntpd_running") is (name == "HostServiceSystem.StartService")
        if name == "LicenseAssignmentManager.UpdateAssignedLicense":
            return s.get("new.ownership", {}).get("esxi_license_id") == p["license_id"]
        network = s.get("new.network", {})
        if name == "HostNetworkSystem.RemoveVirtualNic":
            return not any(v.get("device") == p["device"] for v in network.get("vmks", []))
        if name == "HostNetworkSystem.RemovePortGroup":
            return not any(pg.get("name") == p["name"] for sw in network.get("switches", []) for pg in sw.get("portgroups", []))
        if name == "HostNetworkSystem.RemoveVirtualSwitch":
            return not any(sw.get("name") == p["name"] for sw in network.get("switches", []))
        if name == "DistributedVirtualSwitch.ReconfigureDvs_Task" and getattr(op, "direction", "execute") == "undo":
            return not any(sw.get("id") == op.target["id"] for sw in network.get("switches", []))
        if op.step == 7:
            if "switch" in p:
                row = next((sw for sw in network.get("switches", []) if sw.get("name") == p["switch"]["name"]), None)
                return bool(row and (p.get("existence_only") or switch_values(row) == switch_values(p["switch"])))
            return any(portgroup_values(pg, sw) == portgroup_values(p.get("portgroup", {}), sw) for sw in network.get("switches", []) if sw.get("name") == p.get("switch_name") for pg in sw.get("portgroups", []))
        if name == "HostNetworkSystem.AddVirtualNic":
            return any(all(v.get(k) == p["vmk"].get(k) for k in ("ip", "mask", "mtu", "tcpip_stack", "portgroup", "switch")) for v in network.get("vmks", []))
        if name == "HostVirtualNicManager.SelectVnicForNicType":
            return any(v.get("ip") == p["ip"] and p["role"] in v.get("roles", []) for v in network.get("vmks", []))
        if name == "ClusterComputeResource.MoveInto_Task":
            own = s.get("new.ownership", {})
            return own.get("location") == "target_cluster" and own.get("cluster_id") == self.plan["target"]["id"] and s.get("new.runtime", {}).get("maintenance") is True and membership_state(s, self.initial)["ready"]
        if name == "VsanVcClusterConfigSystem.VsanClusterReconfig":
            return any(d["name"] == p["fault_domain"] and self.new_id in d.get("hosts", []) for d in s.get("cluster.settings", {}).get("fault_domains", []))
        if name == "VsanVcDiskManagementSystem.InitializeDiskMappings":
            return any(g.get("cache", {}).get("id") == p["group"]["cache"] and sorted(d["id"] for d in g.get("capacity", [])) == sorted(p["group"]["capacity"]) for g in s.get("new.disk_groups", []))
        if name == "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary":
            return self.health_retests == 1 and self.health_retest_verified and s.known("cluster.health")
        if name == "ComputeResource.Destroy_Task":
            return s.get("new.ownership", {}).get("owner") == "none"
        return False

    def _undo_hostname_evidence(self, expected, before, current):
        prior = _dns_name(before.get("new.base", {})) if before is not None else None
        vcenter = _dns_name(current.get("new.base", {})) if current is not None else None
        direct, reason = None, ""
        try:
            direct = _dns_name(self.reader.read_actual_hostname(self.plan["new_host"], self.new_password, self.scope))
            if not direct["hostname"] or not isinstance(direct["domain"], str):
                raise ValueError("直连未取得完整主机名和域名")
        except Exception as exc:
            direct = None
            reason = clean(f"{type(exc).__name__}: {exc}", self._secrets)
        expected = _dns_name(expected)
        if any(value is not None and value["hostname"] and isinstance(value["domain"], str) and value != expected
               for value in (direct, vcenter)):
            status = "不一致"
        elif direct == expected and vcenter == expected and direct["hostname"]:
            status = "已恢复"
        else:
            status = "未能核实"
        return clean({"status": status, "expected": expected, "vcenter_before": prior, "vcenter_after": vcenter,
                      "vcenter_source": "vCenter HostSystem.config.network.dnsConfig",
                      "direct": direct, "direct_source": "ESXi 直连 esxcli system hostname get",
                      "direct_error": reason, "hostd_refresh": "未执行",
                      "vcenter_changes": _leaf_differences(vcenter, prior, "new.base") if prior and vcenter else []},
                     self._secrets)

    @staticmethod
    def _require_undo_hostname(evidence):
        if evidence["status"] == "已恢复":
            return
        raw = "LiveUndoHostnameMismatch" if evidence["status"] == "不一致" else "LiveUndoHostnameUnverified"
        error = OperationError(raw, f"撤销主机名{evidence['status']}。请在 ESXi 核对实际名称，必要时按现场流程刷新，再读回并续撤。")
        error.hostname_verification = evidence
        raise error

    def apply(self, op):
        kind = op.target.get("type", "")
        display = self._snapshot.get("new.identity", {}).get("name")
        if kind == "Folder":
            display = self.plan.get("target", {}).get("datacenter", "数据中心") + "／主机文件夹"
        elif kind in ("ClusterComputeResource", "VsanVcClusterConfigSystem", "VsanVcClusterHealthSystem"):
            display = self.plan.get("target", {}).get("name")
        elif kind == "DistributedVirtualSwitch":
            display = next((s.get("name") for s in self.plan.get("network", {}).get("switches", []) if (s.get("id") or s.get("name")) == op.target.get("id")), "规划 vDS")
        entry = {"at": now(), "step": op.step, "substep": op.substep, "method": op.method, "direction": getattr(op, "direction", "execute"),
                 "target": {**op.target, "name": display, "address": self.plan.get("new_host")}, "parameters": clean(deepcopy(op.parameters), self._secrets), "status": "running"}
        self.log.append(entry)
        self.event_callback({"stage": "before_call", "entry": clean(deepcopy(entry), self._secrets)})
        start = self.clock()
        before = self.read()
        verify_hostname = (op.direction == "undo" and op.method == "HostNetworkSystem.UpdateDnsConfig"
                           and _dns_name(before.get("new.base")) != _dns_name(op.parameters["base"]))
        try:
            self.refresh_before_step(op.step)
            if self._scoped_readback:
                expected, current = comparison_states(before, self._snapshot)
                if expected != current:
                    self._snapshot = before
                    raise OperationError("LiveReadbackStateChanged", "下一次完整读回发现其他现状变化，本子步骤未发写。请继续重新核对。")
            self._scoped_readback = False
            existing = next((p for p in self.pending_tasks if p["status"] == "running" and p["operation"] == clean(asdict(op), self._secrets)), None)
            if existing:
                if not self._matched(op):
                    task = vim.Task(existing["task_id"], self.handles["si"]._stub)
                    if self._wait(task, op, entry) and not self._matched(op):
                        raise OperationError("LiveTaskStillRunning", "原任务仍在运行或读回未核实，禁止重复发写", existing["task_id"])
                self.refresh_before_step(op.step)
                if self._matched(op):
                    if verify_hostname:
                        entry["hostname_verification"] = self._undo_hostname_evidence(op.parameters["base"], before, self._snapshot)
                        self._require_undo_hostname(entry["hostname_verification"])
                    existing["status"] = "completed"
                    entry.update(status="completed", reused_pending_task=True, task_id=existing["task_id"])
                    return {"status": "completed", "task": existing["task_id"], "readback_attempts": 1, "reused_pending_task": True}
            own = self.read().get("new.ownership", {})
            already_moved = op.method == "ClusterComputeResource.MoveInto_Task" and own.get("location") == "target_cluster" and own.get("cluster_id") == self.plan["target"]["id"]
            if already_moved:
                result = None  # An earlier MoveInto effected; only wait for convergence.
                entry["reused_existing_membership"] = True
            else:
                native, alias, kwargs = self._prepare(op)
                result = self._invoke(op, native, alias, kwargs)
            if op.method == "ComputeResource.Destroy_Task":
                # Use the already established direct ESXi session once the VC
                # inventory object becomes invalid; never reconnect implicitly.
                self._detached = True
            if op.method == "VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary":
                self.health_retest_verified = True
                self._snapshot.put("cluster.health", cached_health(result), "真实第13步健康复测（唯一一次）")
                for key, row in derived_health(result).items():
                    self._snapshot.put("cluster." + key, row, "真实健康复测派生")
            timed_out = self._wait(result, op, entry)
            deadline = self.clock() + float(self.timeouts.get("readback", 30))
            attempts = 0
            while True:
                attempts += 1
                try:
                    scoped = self._readback_operation(op)
                except (ReadFailure, OperationError) as exc:
                    if verify_hostname:
                        evidence = self._undo_hostname_evidence(op.parameters["base"], before, None)
                        evidence["vcenter_error"] = clean(str(exc), self._secrets)
                        entry["hostname_verification"] = evidence
                        if isinstance(exc, OperationError):
                            exc.hostname_verification = evidence
                    raise
                matched = self._matched(op)
                expired = self.clock() >= deadline
                if verify_hostname and (matched or expired):
                    entry["hostname_verification"] = self._undo_hostname_evidence(op.parameters["base"], before, self._snapshot)
                    self._require_undo_hostname(entry["hostname_verification"])
                if matched:
                    self._scoped_readback = scoped
                    break
                if expired:
                    raise OperationError("LiveReadbackMismatch", "真实读回与方案不一致，传播等待约 30 秒后仍未核实；保留现场", entry.get("task_id", "同步调用"))
                self.sleep(min(self.poll_interval, max(0, deadline - self.clock())))
                self.event_callback({"stage": "readback_wait", "attempt": attempts, "step": op.step, "substep": op.substep})
            entry.update(status="completed", completed_at=now(), readback_attempts=attempts, timeout_readback_success=timed_out, readback={"matched": True})
            self._remember_created(op, before)
            return {"status": "completed", "task": entry.get("task_id", "同步调用"), "readback_attempts": attempts, "timeout_readback_success": timed_out}
        except ReadFailure as exc:
            entry.update(status="failed", error=READ_FAILED, explanation=str(exc), completed_at=now())
            raise
        except Exception as exc:
            error = self._error(exc)
            if not self._session_broken and error.raw != "LiveReadbackStateChanged" and not getattr(error, "hostname_verification", None):
                try:
                    self.refresh_before_step(op.step)
                except Exception:
                    pass
            rejected = "PermissionDenied" in error.raw or error.raw == MAINTENANCE_REQUIRED
            entry.update(status="rejected" if rejected else "failed", error=error.raw, explanation=error.explanation, completed_at=now())
            raise error
        finally:
            entry["elapsed_seconds"] = round(self.clock() - start, 3)
            entry["changes"] = [] if entry.get("error") == MAINTENANCE_REQUIRED else clean(SimulatedEnvironment.diff(before, self._snapshot), self._secrets)

    def _remember_created(self, op, before):
        if getattr(op, "direction", "execute") != "execute":
            return
        if op.step == 2:
            self.created["registered"] = True
        elif op.method == "HostNetworkSystem.AddVirtualNic":
            old = {v["device"] for v in before.get("new.network", {}).get("vmks", [])}
            self.created["vmks"].extend(v["device"] for v in self._snapshot.get("new.network", {}).get("vmks", []) if v["device"] not in old)
        elif op.method == "HostNetworkSystem.AddVirtualSwitch":
            self.created["switches"].append(op.parameters["switch"]["name"])
        elif op.method == "HostNetworkSystem.AddPortGroup":
            self.created["portgroups"].append(op.parameters["portgroup"]["name"])
        elif op.method == "DistributedVirtualSwitch.ReconfigureDvs_Task":
            self.created["dvs"].append(op.target["id"])

    def read_disks_before_creation(self):
        return self.refresh_before_step(12).get("new.disks", [])

    def refresh_reconfirmation(self, step):
        """Recheck all current risks, including health/HA not in point reads."""
        if self._refresh_hook:
            return self.refresh_before_step(step, full_read=True)
        require_allowed(self._snapshot, self.registry)
        self._last_refreshed = step
        fresh = self._read_full_environment()
        if fresh.get("vc.about", {}).get("instance_uuid") != self.initial.get("vc.about", {}).get("instance_uuid") or fresh.get("new.identity", {}).get("uuid") != self.scope or fresh.get("cluster.identity", {}).get("id") != self.plan["target"]["id"]:
            raise OperationError("LiveReconfirmationIdentityMismatch", "重新核查的目标身份变化，禁止继续")
        require_allowed(fresh, self.registry)
        self._snapshot = fresh
        return self.read()

    def enter_final_checks(self):
        if self._refresh_hook:
            self.refresh_before_step(10, full_read=True)
        else:
            # Full precheck is intentionally only performed at the final gate.
            fresh = self._read_full_environment()
            if fresh.get("vc.about", {}).get("instance_uuid") != self.initial.get("vc.about", {}).get("instance_uuid") or fresh.get("new.identity", {}).get("uuid") != self.scope or fresh.get("cluster.identity", {}).get("id") != self.plan["target"]["id"]:
                raise OperationError("LiveFinalIdentityMismatch", "最终全量读取的身份与已核准执行目标不一致，未发送网络探测")
            require_allowed(fresh, self.registry)
            self._snapshot = fresh
        pings = self.reader.final_pings(self.read(), self.plan, self.new_password) if hasattr(self.reader, "final_pings") else None
        if pings is None:
            raise OperationError("LiveFinalPingUnavailable", "真实大包 ping 读取接口未接入，禁止用模拟结果通过最终检查")
        for row in pings:
            source = next((v for v in self._snapshot.get("new.network", {}).get("vmks", []) if v.get("device") == row.get("source_vmk")), {})
            row.setdefault("source_ip", source.get("ip"))
            row.update(simulation=False, count=3, dont_fragment=True)
            row.setdefault("payload_bytes", row.get("payload"))
        self._snapshot.put("execution.pings", pings, "真实新主机 esxcli network diag ping，DF、MTU-28、每目标3包")

    def export_state(self):
        return clean({"scope": self.scope, "vcenter_uuid": self.initial.get("vc.about", {}).get("instance_uuid"),
                      "cluster_id": self.plan["target"]["id"], "new_id": self.new_id, "created": deepcopy(self.created), "health_retests": self.health_retests,
                      "health_retest_verified": self.health_retest_verified, "health_requested_at": self._health_requested_at,
                      "pending_tasks": self.pending_tasks, "detached": self._detached})

    def restore_state(self, state):
        if state.get("scope") != self.scope or state.get("vcenter_uuid") != self.initial.get("vc.about", {}).get("instance_uuid") or state.get("cluster_id") != self.plan["target"]["id"]:
            raise OperationError("LiveProvenanceMismatch", "执行记录身份不一致，不能恢复新增对象白名单")
        created = state.get("created", {})
        if set(created) != set(self.created) or any(not isinstance(created.get(key), list) or not all(isinstance(v, str) for v in created[key]) for key in ("vmks", "switches", "portgroups", "dvs")) or not isinstance(created.get("registered"), bool):
            raise OperationError("LiveProvenanceInvalid", "新增对象记录格式无效")
        old = self.initial.get("new.network", {})
        if set(created["vmks"]) & {v["device"] for v in old.get("vmks", [])} or set(created["switches"]) & {v["name"] for v in old.get("switches", [])} or set(created["portgroups"]) & {p["name"] for sw in old.get("switches", []) for p in sw.get("portgroups", [])}:
            raise OperationError("LiveProvenanceUnsafe", "不能把执行前已有对象登记为本次创建")
        if created["registered"] and self.initial.get("new.ownership", {}).get("owner") == "this":
            raise OperationError("LiveProvenanceUnsafe", "执行前已在 vCenter 的主机不能标为本次登记")
        self.created = deepcopy(created)
        count = state.get("health_retests", 0)
        if count not in (0, 1):
            raise OperationError("LiveProvenanceInvalid", "健康复测次数无效")
        self.health_retests = count
        self.health_retest_verified = state.get("health_retest_verified") is True
        self._health_requested_at = state.get("health_requested_at")
        pending = state.get("pending_tasks", [])
        if not isinstance(pending, list) or any(not isinstance(p, dict) or not isinstance(p.get("task_id"), str) or p.get("status") not in ("running", "completed", "failed") for p in pending):
            raise OperationError("LiveProvenanceInvalid", "待完成任务记录无效")
        self.pending_tasks = deepcopy(pending)
        self.new_id = str(state.get("new_id") or self.new_id)
        self._detached = bool(state.get("detached"))

    def _undo_target(self, method, step, parameters, resource=None):
        kind = UNDO_WHITELIST[method][0]
        return Operation(step, method, {"type": kind, "id": resource or self.scope, "host": self.scope}, parameters,
                         "撤销第 " + str(step) + " 步", direction="undo")

    def undo_step(self, before, after, step, operator, created=None):
        if isinstance(before, dict):
            before = Snapshot.from_dict(before)
        if isinstance(after, dict):
            after = Snapshot.from_dict(after)
        self.refresh_before_step(step)
        if self._snapshot.get("new.ownership", {}).get("location") == "target_cluster" or self._snapshot.get("new.vsan", {}).get("member"):
            raise OperationError("LiveUnsafeUndoAfterJoin", "主机已加入 vSAN，仅生成清单，不能执行自动撤销")
        path = {8: "new.network", 7: "new.network", 6: "new.ownership", 5: "new.base", 4: "new.base", 3: "new.runtime", 2: "new.ownership"}.get(step)
        if path is None:
            raise OperationError("LiveUndoStepNotAllowed", "此步骤没有批准的真实撤销")
        observed, expected = self._snapshot.get(path), after.get(path)
        restored = before.get(path)
        if step == 6:
            observed, expected = (observed or {}).get("esxi_license_id"), (expected or {}).get("esxi_license_id")
            restored = (restored or {}).get("esxi_license_id")
        elif step == 3:
            observed, expected = (observed or {}).get("maintenance"), (expected or {}).get("maintenance")
            restored = (restored or {}).get("maintenance")
        if observed == restored:
            result = {"undo_method": "真实读回确认该步已撤销，未重复写", "changes": [], "already_restored": True}
            if step == 4 and _dns_name(restored) != _dns_name(expected):
                evidence = self._undo_hostname_evidence(restored, None, self._snapshot)
                self._require_undo_hostname(evidence)
                result["hostname_verification"] = evidence
            return result
        if observed != expected:
            error = OperationError("LiveUndoConflict: " + path, "当前配置与记录改后值不一致，可能已被人工修改；请逐项核对，不会强制撤销")
            error.differences = clean(_leaf_differences(observed, expected, path), self._secrets)
            self.external_events.append({"at": now(), "step": step, "status": "undo_conflict", "differences": error.differences})
            raise error
        operations = []
        old_net, new_net = before.get("new.network", {}), after.get("new.network", {})
        if step == 8:
            existing = {v["device"] for v in old_net.get("vmks", [])}
            for row in reversed(new_net.get("vmks", [])):
                if row["device"] not in existing:
                    if row["device"] not in self.created["vmks"] or "management" in row.get("roles", []):
                        raise OperationError("LiveUndoNotCreated", "只允许删除有本次创建记录的非管理 vmk")
                    operations.append(self._undo_target("HostNetworkSystem.RemoveVirtualNic", 8, {"device": row["device"]}))
        elif step == 7:
            old_switches = {v["name"]: v for v in old_net.get("switches", [])}
            for sw in reversed(new_net.get("switches", [])):
                if sw["name"] in old_switches:
                    old_sw = old_switches[sw["name"]]
                    old_pgs = {p["name"]: p for p in old_sw.get("portgroups", [])}
                    for pg in reversed(sw.get("portgroups", [])):
                        if pg["name"] not in old_pgs:
                            self._check_removable_pg(pg["name"])
                            operations.append(self._undo_target("HostNetworkSystem.RemovePortGroup", 7, {"name": pg["name"]}))
                        elif pg != old_pgs[pg["name"]]:
                            operations.append(self._undo_target("HostNetworkSystem.UpdatePortGroup", 7, {"switch_name": sw["name"], "portgroup": old_pgs[pg["name"]]}))
                    if any(sw.get(k) != old_sw.get(k) for k in ("mtu", "uplinks", "teaming")):
                        operations.append(self._undo_target("HostNetworkSystem.UpdateVirtualSwitch", 7, {"switch": old_sw}))
                elif sw.get("type") == "vds":
                    if sw.get("id") not in self.created["dvs"] or any(v.get("switch") == sw["name"] for v in self._snapshot.get("new.network", {}).get("vmks", [])):
                        raise OperationError("LiveUnsafeDvsRemoval", "只允许移出本次加入且已无 vmk 的新主机 vDS 成员")
                    operations.append(self._undo_target("DistributedVirtualSwitch.ReconfigureDvs_Task", 7, {"switch": sw}, sw["id"]))
                else:
                    if sw["name"] not in self.created["switches"]:
                        raise OperationError("LiveUndoNotCreated", "交换机不是本次创建")
                    for pg in reversed(sw.get("portgroups", [])):
                        self._check_removable_pg(pg["name"])
                        operations.append(self._undo_target("HostNetworkSystem.RemovePortGroup", 7, {"name": pg["name"]}))
                    if any(v.get("switch") == sw["name"] for v in self._snapshot.get("new.network", {}).get("vmks", [])):
                        raise OperationError("LiveUnsafeSwitchRemoval", "交换机仍有 vmk，不可删除")
                    operations.append(self._undo_target("HostNetworkSystem.RemoveVirtualSwitch", 7, {"name": sw["name"]}))
        elif step == 6:
            old_id = before.get("new.ownership", {}).get("esxi_license_id")
            if not old_id:
                raise OperationError("LiveOriginalLicenseUnknown", "没有可靠原许可，不能猜测评估许可或清空分配")
            operations.append(self._undo_target("LicenseAssignmentManager.UpdateAssignedLicense", 6, {"license_id": old_id}))
        elif step == 5:
            old, changed = before.get("new.base", {}), after.get("new.base", {})
            if old.get("ntpd_running") is False and changed.get("ntpd_running") is True:
                operations.append(self._undo_target("HostServiceSystem.StopService", 5, {"service": "ntpd"}))
            if old.get("ntpd_policy") != changed.get("ntpd_policy"):
                operations.append(self._undo_target("HostServiceSystem.UpdateServicePolicy", 5, {"service": "ntpd", "policy": old["ntpd_policy"]}))
            if old.get("ntp_servers") != changed.get("ntp_servers"):
                operations.append(self._undo_target("HostDateTimeSystem.UpdateDateTimeConfig", 5, {"ntp_servers": old["ntp_servers"]}))
        elif step == 4:
            operations.append(self._undo_target("HostNetworkSystem.UpdateDnsConfig", 4, {"base": {k: before.get("new.base", {}).get(k) for k in ("hostname", "domain", "dns_servers", "search_domains")}}))
        elif step == 3:
            if before.get("new.runtime", {}).get("maintenance") is False:
                operations.append(self._undo_target("HostSystem.ExitMaintenanceMode_Task", 3, {}))
        elif step == 2:
            if not self.created["registered"] or before.get("new.ownership", {}).get("owner") == "this":
                raise OperationError("LiveUnsafeUnregister", "第2步不是本次登记，不允许从vCenter移除")
            host = self._native_host()
            operations.append(self._undo_target("ComputeResource.Destroy_Task", 2, {}, identifier(host.parent)))
        self._undo_context = {"step": step, "before": before.to_dict(), "after": after.to_dict(),
                              "operations": [(op.method, deepcopy(op.parameters), deepcopy(op.target)) for op in operations]}
        completed = []
        try:
            for op in operations:
                completed.append(self.apply(op))
        finally:
            self._undo_context = None
        return {"undo_method": "经撤销白名单调用真实 SDK", "step": step, "operator": operator,
                "results": completed, "changes": SimulatedEnvironment.diff(after, self.read())}

    def _check_removable_pg(self, name):
        if name not in self.created["portgroups"] or any(v.get("portgroup") == name for v in self._snapshot.get("new.network", {}).get("vmks", [])):
            raise OperationError("LiveUnsafePortgroupRemoval", "只允许删除本次创建且没有 vmk 使用的端口组")

    def _fresh_fault_domains(self):
        if self._injected_handles and "fault_domains" in self.handles:
            return deepcopy(self.handles["fault_domains"])
        domains = {}
        for host in self.handles["cluster"].host:
            name = field(host.config, "vsanHostConfig.faultDomainInfo.name")
            if name:
                domains.setdefault(name, []).append(identifier(host))
        return [{"name": name, "hosts": sorted(members)} for name, members in sorted(domains.items())]

    def close(self):
        for name in ("esxi_si", "si"):
            service = self.handles.get(name)
            if service and self.disconnector and not self._injected_handles:
                try:
                    self.disconnector(service)
                except Exception:
                    pass
        self._connected = False
