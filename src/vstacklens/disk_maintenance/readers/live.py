"""Read vCenter and normalize evidence. There is no execution-backend import."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, build_opener
from xml.etree import ElementTree

from pyVmomi import SoapStubAdapter, VmomiSupport, pbm, vim

from vstacklens.collection.tls_policy import create_ssl_context, verify_peer_certificate
from vstacklens.vsan_expansion.model import clean
from vstacklens.vsan_expansion.readers.certificates import read_certificate_fingerprint
from vstacklens.vsan_expansion.readers.normalize import field, identifier, plain

from ..model import (
    Certificate, Disk, Evidence, Estimate, HealthItem, Host, MODES, Snapshot, Sync,
    node_uuid_issue, normalize_address, now, supported_version,
)
from .components import SOURCE, decode, prove
from .guard import query
from .normalize import boolean, efficiency, integer, inventory, rows, text


@dataclass(frozen=True, repr=False)
class Credentials:
    address: str
    username: str
    password: str


class ReadError(RuntimeError):
    pass


RESOURCE_SOURCE = "VsanGetResourceCheckStatus（绑定集群、主机和迁移方式）"
NODE_SOURCE = "HostVsanSystem.QueryHostStatus.nodeUuid"
RESOURCE_COMPLETED = {"resourceCheckCompleted", "completed"}
RESOURCE_RUNNING = {"resourceCheckRunning", "running"}
RESOURCE_INACTIVE = RESOURCE_COMPLETED | {
    "resourceCheckUninitialized", "resourceCheckFailed", "resourceCheckCancelled",
    "resourceCheckNoRecentValue", "resourceCheckNotSupported",
}


def resource_spec(node_uuid, mode):
    return vim.vsan.ResourceCheckSpec(operation="EnterMaintenanceMode", entities=[node_uuid],
        maintenanceSpec=vim.host.MaintenanceSpec(vsanMode=vim.vsan.host.DecommissionMode(objectAction=mode)))


def nested_model(model):
    name = text(model)
    return name.casefold().startswith("vmware") if name else None


def _node_uuid(status):
    node = text(field(status, "nodeUuid"))
    cluster = text(field(status, "uuid"))
    return node.casefold() if node and (not cluster or node.casefold() != cluster.casefold()) else None


@dataclass(repr=False)
class ReadScope:
    service: object
    cluster: object
    hosts: list
    mos: dict
    snapshot: Snapshot
    secrets: tuple
    task_manager: object | None = None

    def host(self, host_id):
        matches = [h for h in self.hosts if identifier(h) == host_id]
        if len(matches) != 1:
            raise ReadError("实际会话中的目标主机不唯一")
        return matches[0]

    def resource_status(self, node_uuid=None, mode=None):
        kwargs = {"cluster": self.cluster}
        if node_uuid is not None and mode is not None:
            kwargs["resourceCheckSpec"] = resource_spec(node_uuid, mode)
        return query(self.mos.get("estimate"), "GetResourceCheckStatus", **kwargs)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _vsan_factory(service, *, address, ssl_context, timeout):
    """Negotiate the exact endpoint without changing the process SSL policy."""
    import vsanapiutils

    opener = build_opener(_NoRedirect(), HTTPSHandler(context=ssl_context))
    with opener.open(f"https://{address}/sdk/vsanServiceVersions.xml", timeout=timeout) as response:
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ReadError("vSAN 版本响应过大")
    document = ElementTree.fromstring(data)
    supported = VmomiSupport.newestVersions.GetName("vsan")
    versions = [vsanapiutils.getVsanVersionFromNamespace(item.text, supported)
                for ns in document.iter("namespace") if ns.findtext("name") == "urn:vsan"
                for item in ns.iter("version") if item.text]
    version = next((v for v in versions if v and v.startswith("vsan.version.")), None)
    if not version:
        raise ReadError("目标未返回可协商的 vSAN 版本")
    endpoint = urlsplit("https://" + address)
    stub = SoapStubAdapter(host=endpoint.hostname, port=endpoint.port or 443,
                          path=vsanapiutils.VSAN_API_VC_SERVICE_ENDPOINT, version=version,
                          sslContext=ssl_context, httpConnectionTimeout=timeout)
    stub.cookie = service._stub.cookie
    classes = {
        "config": (vim.cluster.VsanVcClusterConfigSystem, "vsan-cluster-config-system"),
        "disk": (vim.cluster.VsanVcDiskManagementSystem, "vsan-disk-management-system"),
        "witness": (vim.cluster.VsanVcStretchedClusterSystem, "vsan-stretched-cluster-system"),
        "health": (vim.cluster.VsanVcClusterHealthSystem, "vsan-cluster-health-system"),
        "sync": (vim.cluster.VsanObjectSystem, "vsan-cluster-object-system"),
        "space": (vim.cluster.VsanSpaceReportSystem, "vsan-cluster-space-report-system"),
        "estimate": (vim.vsan.VsanResourceCheckSystem, "vsan-cluster-resource-check-system"),
    }
    return {key: cls(moid, stub) for key, (cls, moid) in classes.items()}


def _cookie(service):
    cookie = SimpleCookie()
    cookie.load(field(service, "_stub.cookie", ""))
    item = cookie.get("vmware_soap_session")
    return item.value if item else None


@contextmanager
def _pbm(service, address, context, timeout):
    token = _cookie(service)
    if not token:
        raise ReadError("未取得可复用的 PBM 会话")
    endpoint = urlsplit("https://" + address)
    canonical = SimpleCookie()
    canonical["vmware_soap_session"] = token
    stub = SoapStubAdapter(host=endpoint.hostname, port=endpoint.port or 443, path="/pbm/sdk",
                          version=pbm.compliance.ComplianceManager._GetMethodInfo("QueryByRollupComplianceStatus").version,
                          sslContext=context, httpConnectionTimeout=timeout)
    stub.cookie = canonical.output(header="").strip()
    http, request = VmomiSupport.GetHttpContext(), VmomiSupport.GetRequestContext()
    absent = object()
    previous = [(http, "cookies", http.get("cookies", absent)),
                (request, "vcSessionCookie", request.get("vcSessionCookie", absent))]
    http["cookies"], request["vcSessionCookie"] = canonical, token
    try:
        yield query(pbm.ServiceInstance("ServiceInstance", stub), "RetrieveContent").complianceManager
    finally:
        for context, key, value in previous:
            if value is absent:
                context.pop(key, None)
            else:
                context[key] = value
        stub.DropConnections()


def _clusters(folder):
    stack = [folder]
    seen = set()
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, vim.ClusterComputeResource) or field(node, "_wsdlName") == "ClusterComputeResource":
            yield node
        else:
            stack.extend(reversed(rows(field(node, "childEntity")) or []))
            stack.append(field(node, "hostFolder"))


def _direct_hosts(folder):
    stack = [folder]
    seen = set()
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, vim.HostSystem) or field(node, "_wsdlName") == "HostSystem":
            yield node
        else:
            stack.extend(rows(field(node, "childEntity")) or [])
            stack.extend(rows(field(node, "host")) or [])
            stack.append(field(node, "hostFolder"))


class LiveReader:
    def __init__(self, credentials: Credentials, *, connector=None, disconnector=None,
                 vsan_factory=None, certificate_reader=None, pbm_factory=None,
                 esxi_credentials=None, timeout=15):
        if not 1 <= timeout <= 300:
            raise ValueError("读取超时范围为 1 至 300 秒")
        injected = connector is not None
        if not injected:
            from pyVim.connect import Disconnect, SmartConnect
            connector, disconnector = SmartConnect, disconnector or Disconnect
        self.credentials = credentials
        self.address = normalize_address(credentials.address)
        self.connector = connector
        self.disconnector = disconnector or (lambda _service: None)
        self.vsan_factory = vsan_factory or ((lambda *_a, **_kw: {}) if injected else _vsan_factory)
        self.certificate_reader = certificate_reader or ((lambda *_a, **_kw: None) if injected else read_certificate_fingerprint)
        self.pbm_factory = pbm_factory or (None if injected else _pbm)
        # The host owns approval and credentials. A missing field alone never
        # causes discovery or a connection to a hostname from inventory.
        self.esxi_credentials = esxi_credentials
        self.timeout = timeout

    @contextmanager
    def _session(self, credentials=None, *, api_type="VirtualCenter"):
        credentials = credentials or self.credentials
        endpoint = urlsplit("https://" + normalize_address(credentials.address))
        context = create_ssl_context()
        service = None
        secrets = (credentials.password, credentials.username)
        try:
            try:
                service = self.connector(host=endpoint.hostname, port=endpoint.port or 443,
                                         user=credentials.username, pwd=credentials.password,
                                         sslContext=context, httpConnectionTimeout=self.timeout)
                secrets += tuple(v for v in (_cookie(service),) if v)
                content = query(service, "RetrieveContent")
                about = field(content, "about")
                if field(about, "apiType") != api_type or (api_type == "VirtualCenter" and not text(field(about, "instanceUuid"))):
                    raise ReadError("连接端类型或 vCenter instanceUuid 与预期不符")
            except Exception as exc:
                safe = clean(f"{type(exc).__name__} · {exc}", secrets)
                if isinstance(exc, TimeoutError):
                    raise TimeoutError(safe) from None
                raise ReadError(safe) from None
            yield service, content, about, context, secrets
        finally:
            if service is not None:
                try:
                    self.disconnector(service)
                except Exception:
                    # Cleanup must not replace a dispatched-call outcome.
                    pass

    def discover(self):
        with self._session() as (_, content, about, _, secrets):
            return {"address": self.address, "version": text(field(about, "version")),
                    "instance_uuid": text(field(about, "instanceUuid")),
                    "clusters": [{"id": identifier(c), "name": clean(c.name, secrets)} for c in _clusters(content.rootFolder)]}

    def read(self, cluster_id: str) -> Snapshot:
        with self.scoped(cluster_id) as scope:
            return scope.snapshot

    @contextmanager
    def scoped(self, cluster_id: str, *, expected=None, target=None, probe=False):
        """Keep normalized reads and scoped MORs in the very same session."""
        with self._session() as (service, content, about, context, secrets):
            matches = [c for c in _clusters(content.rootFolder) if cluster_id in {identifier(c), c.name}]
            if len(matches) != 1:
                raise ReadError("目标集群未读到或名称重复，请使用唯一标识")
            cluster = matches[0]
            if expected is not None and (self.address, text(field(about, "instanceUuid")).casefold(), identifier(cluster)) != tuple(expected):
                raise ReadError("会话地址、vCenter UUID 或集群与方案不一致")
            s = Snapshot(origin="live", address=self.address, instance_uuid=text(field(about, "instanceUuid")),
                         vcenter_version=text(field(about, "version")), vcenter_build=text(field(about, "build")),
                         cluster_id=identifier(cluster), cluster_name=cluster.name)
            def capture(key, source, read, *, private=()):
                try:
                    value = read()
                    s.evidence[key] = Evidence(source=source, state="missing" if value is None else "read")
                    return value
                except Exception as exc:
                    s.evidence[key] = Evidence(source=source, state="error", reason=clean(f"{type(exc).__name__} · {exc}", (*secrets, *private)))
                    return None

            cert = capture("certificate", "本次地址 TLS 对端证书", lambda: self.certificate_reader(self.address, timeout=self.timeout))
            if cert and cert.get("sha256"):
                s.certificate = Certificate(sha256=cert["sha256"], sha1=cert.get("sha1"), read_at=cert.get("read_at") or now(),
                                            source="TLS 对端摘要，沿用主程序连接策略", verified=verify_peer_certificate())
            configured = capture("cluster.config", "ClusterComputeResource.configurationEx", lambda: cluster.configurationEx)
            native_hosts = capture("cluster.hosts", "ClusterComputeResource.host", lambda: rows(cluster.host))
            s.vsan_enabled = boolean(field(configured, "vsanConfigInfo.enabled"))
            drs_enabled = boolean(field(configured, "drsConfig.enabled"))
            s.drs = "disabled" if drs_enabled is False else text(field(configured, "drsConfig.defaultVmBehavior")) if drs_enabled else None
            s.ha_enabled = boolean(field(configured, "dasConfig.enabled"))
            s.ha_admission = boolean(field(configured, "dasConfig.admissionControlEnabled"))
            mos = capture("vsan.interfaces", "vSAN 同一 vCenter 的版本协商", lambda: self.vsan_factory(
                service, address=self.address, ssl_context=context, timeout=self.timeout)) or {}
            try:
                health = self._read_cluster(s, cluster, native_hosts, content, mos, capture)
                s.hosts = [] if native_hosts is not None else None
                vms = {}
                vm_inventory_known = native_hosts is not None
                for native in native_hosts or []:
                    host_vms = capture(f"{identifier(native)}.vms", "HostSystem.vm/runtime/config", lambda: rows(native.vm))
                    vm_inventory_known &= host_vms is not None
                    if host_vms is not None:
                        vms.update({identifier(vm): vm for vm in host_vms})
                    host = self._read_host(s, native, host_vms, mos, capture, secrets)
                    self._disk_health(s, host, health)
                    self._supplement_disks(s, host, capture)
                    s.hosts.append(host)
                if s.vsan_enabled is True:
                    issue = s.vsan_node_issue
                    s.evidence["cluster.vsan_nodes"] = Evidence(
                        source=NODE_SOURCE, state="missing" if issue else "read", reason=issue or "")
                self._read_policies(s, service, vms, vm_inventory_known, context, capture)
                norm = Snapshot.model_validate(clean(s.model_dump(mode="json"), secrets))
                scope = ReadScope(service, cluster, native_hosts or [], mos, norm, secrets,
                                  task_manager=field(content, "taskManager"))
                if target:
                    host_id, disk_name = target
                    disk_host = norm.host(host_id)
                    disk = disk_host.disk(disk_name) if disk_host else None
                    if disk and disk.vsan_uuid and disk.role == "capacity" and (probe or disk.state in {"failed", "pdl", "missing"}):
                        self._disk_dependency(scope, disk_host, disk, probe=probe)
                yield scope
            finally:
                stubs = {id(stub): stub for item in mos.values() if (stub := field(item, "_stub")) is not None}
                for stub in stubs.values():
                    stub.DropConnections()

    def _disk_dependency(self, scope, host, disk, *, probe):
        snapshot = scope.snapshot
        try:
            native = scope.host(host.id)
            if text(field(native, "hardware.systemInfo.uuid")) != host.uuid or not host.uuid:
                raise ReadError("组件查询主机硬件 UUID 不符")
            internal = field(native, "configManager.vsanInternalSystem")
            payload = query(internal, "QueryObjectsOnPhysicalVsanDisk", disks=[disk.vsan_uuid])
            data = decode(payload)
            if probe:
                snapshot.observations["component_payload"] = clean(data, scope.secrets)
            result = prove(snapshot, host, disk, data)
            snapshot.dependencies.append(result.__class__.model_validate(clean(result.model_dump(mode="json"), scope.secrets)))
            snapshot.evidence["disk_dependencies"] = Evidence(source=SOURCE, state="read" if result.complete else "missing",
                reason=" / ".join(result.unresolved) if result.unresolved else "")
        except Exception as exc:
            snapshot.evidence["disk_dependencies"] = Evidence(source=SOURCE, state="error",
                reason=clean(f"{type(exc).__name__} · {exc}", scope.secrets))

    def probe(self, cluster_id, host_id, disk_name):
        with self.scoped(cluster_id, target=(host_id, disk_name), probe=True) as scope:
            snap = scope.snapshot
            host = snap.host(host_id)
            if not host or not host.disk(disk_name):
                raise ReadError("指定主机或盘未能唯一读取")
            for mode in MODES:
                if issue := snap.vsan_node_issue:
                    snap.evidence["resource_check." + mode] = Evidence(source=RESOURCE_SOURCE, state="missing", reason=issue)
                    continue
                try:
                    raw = scope.resource_status(host.vsan_node_uuid, mode)
                    host.estimates[mode] = self._estimate(raw, RESOURCE_SOURCE)
                    snap.observations.setdefault("resource_check", {})[mode] = clean(plain(raw), scope.secrets)
                except Exception as exc:
                    snap.evidence["resource_check." + mode] = Evidence(
                        source=RESOURCE_SOURCE, state="error", reason=clean(str(exc), scope.secrets))
            return snap

    def _supplement_disks(self, s, host, capture):
        if self.esxi_credentials is None or not host.uuid:
            return
        if host.disks is not None and all(
                d.present is not True or all(value is not None for value in (d.capacity, d.partitions, d.location))
                for d in host.disks):
            return

        def read():
            credentials = self.esxi_credentials(host.model_copy(deep=True))
            if credentials is None:
                return None
            with self._session(credentials, api_type="HostAgent") as (_, content, _, _, secrets):
                matches = list(_direct_hosts(content.rootFolder))
                if len(matches) != 1 or text(field(matches[0], "hardware.systemInfo.uuid")) != host.uuid:
                    raise ReadError("ESXi 直连主机与 vCenter 指定硬件 UUID 不一致")
                native = matches[0]
                if (text(field(native, "config.product.version")), text(field(native, "config.product.build"))) != (host.version, host.build):
                    raise ReadError("ESXi 直连主机版本或构建号已经变化")
                def direct_capture(key, source, callback):
                    return capture(key, source, callback, private=secrets)

                direct = self._read_host(s, native, rows(field(native, "vm")), {}, direct_capture, secrets,
                                         prefix=f"host.{host.id}.direct.")
                cert = direct_capture(f"host.{host.id}.direct.certificate", "已注入地址的 TLS 对端证书", lambda:
                    self.certificate_reader(normalize_address(credentials.address), timeout=self.timeout))
                if cert and cert.get("sha256"):
                    host.direct_certificate = Certificate(sha256=cert["sha256"], sha1=cert.get("sha1"),
                        read_at=cert.get("read_at") or now(), source="直连 ESXi TLS 对端证书", verified=verify_peer_certificate())
                if direct.disks is None:
                    return None
                direct.disks = [Disk.model_validate(clean(d.model_dump(mode="json"), secrets)) for d in direct.disks]
                # Keep vCenter membership and old identity as the authority.
                # Bind supplements by physical identity, not the ESXi MOR.
                if host.disks is None:
                    host.disks = direct.disks
                    return len(host.disks)
                count = 0
                for disk in host.disks:
                    other = direct.disk(disk.name)
                    if not other:
                        continue
                    if not disk.same_device(other):
                        disk.conflicts.append("ESXi 补读身份不一致或不完整")
                        continue
                    for key in ("capacity", "location", "path", "partitions"):
                        before, after = getattr(disk, key), getattr(other, key)
                        if after is None or (key == "location" and not after):
                            continue
                        if before is None or (key == "location" and not before):
                            setattr(disk, key, after)
                            count += 1
                        elif before != after:
                            disk.conflicts.append(f"ESXi {key}" if key != "location" else "location")
                return count

        capture(f"host.{host.id}.esxi_supplement", "仅在证据缺失时通过宿主授权注入直连；核对硬件 UUID、版本和物理设备", read)

    @staticmethod
    def _read_cluster(s, cluster, hosts, content, mos, capture):
        vsan_config = capture("vsan.config", "VsanVcClusterConfigSystem.GetConfigInfoEx", lambda: query(mos.get("config"), "GetConfigInfoEx", cluster=cluster))
        supported = supported_version(s.vcenter_version)
        esa = boolean(field(vsan_config, "vsanEsaEnabled"))
        s.observations["topology"] = {"vsan_enabled": s.vsan_enabled, "vsanEsaEnabled": esa}
        if s.vsan_enabled is True:
            s.architecture = "ESA" if esa is True else "OSA" if esa is False or (
                supported and s.vcenter_version.startswith("7.0")) else None
        s.efficiency = efficiency(field(vsan_config, "dataEfficiencyConfig"))
        s.repair_delay_minutes = integer(field(vsan_config, "extendedConfig.objectRepairTimer"))
        if s.vsan_enabled is True:
            witness = capture("topology.witness", "GetWitnessHosts for selected cluster",
                              lambda: rows(query(mos.get("witness"), "GetWitnessHosts", cluster=cluster)))
            s.two_node = len(hosts) == 2 if hosts is not None else None
            s.stretched = bool(witness and not s.two_node) if witness is not None and hosts is not None else None
            s.observations["topology"]["witness_hosts"] = plain(witness)
            s.observations["topology"]["host_count"] = len(hosts) if hosts is not None else None
        models = capture("platform.host_models", "HostSystem.hardware.systemInfo.model",
                         lambda: [field(h, "hardware.systemInfo.model") for h in hosts] if hosts is not None else None)
        extensions = capture("platform.extensions", "ExtensionManager.extensionList",
                             lambda: rows(content.extensionManager.extensionList))
        markers = [*(models or []), *[field(e, "key") for e in extensions or []], *[field(e, "description.label") for e in extensions or []]]
        s.observations["topology"].update(host_models=models, extensions=markers[len(models or []):])
        if any(isinstance(v, str) and "vxrail" in v.casefold() for v in markers):
            s.vxrail = True
        elif models and all(models) and extensions is not None:
            s.vxrail = False
        health = capture("health", "QueryClusterHealthSummary(fetchFromCache=True)",
                         lambda: query(mos.get("health"), "QueryClusterHealthSummary", cluster=cluster,
                                       fetchFromCache=True, includeObjUuids=True))
        LiveReader._health(s, health)
        synced = capture("sync", "QuerySyncingVsanObjectsSummary", lambda: query(mos.get("sync"), "QuerySyncingVsanObjectsSummary", cluster=cluster))
        if synced is not None:
            s.sync = Sync(objects=integer(field(synced, "totalObjectsToSync")),
                          bytes=integer(field(synced, "totalBytesToSync")),
                          eta_seconds=integer(field(synced, "totalRecoveryETA")))
        space = capture("capacity", "QuerySpaceUsage(whatifCapacityOnly=False)",
                        lambda: query(mos.get("space"), "QuerySpaceUsage", cluster=cluster, whatifCapacityOnly=False))
        if space is not None:
            s.capacity_total = integer(field(space, "totalCapacityB"), positive=True)
            s.capacity_free = integer(field(space, "freeCapacityB"))
        return health

    @staticmethod
    def _disk_health(s, host, health):
        host_rows = rows(field(health, "physicalDisksHealth"))
        matches = [r for r in host_rows or [] if field(r, "hostname") == host.name]
        native = rows(field(matches[0], "disks")) if len(matches) == 1 and not field(matches[0], "error") else None
        s.evidence[f"host.{host.id}.disk_health"] = Evidence(
            source="缓存物理盘健康按主机及 vSAN UUID 关联", state="read" if native is not None else "missing",
            generated_at=s.evidence["health"].generated_at)
        for disk in host.disks or []:
            hits = [r for r in native or [] if disk.vsan_uuid and field(r, "uuid") == disk.vsan_uuid]
            if len(hits) == 1:
                disk.health = text(field(hits[0], "summaryHealth"))

    @staticmethod
    def _health(s, health):
        if health is None:
            return
        timestamp = field(health, "timestamp")
        if isinstance(timestamp, datetime):
            s.evidence["health"].generated_at = timestamp.isoformat()
        s.health_color = text(field(health, "overallHealth"))
        group_rows = rows(field(health, "groups"))
        if group_rows is not None and all(rows(field(g, "groupTests")) is not None for g in group_rows):
            tests = [t for g in group_rows for t in rows(field(g, "groupTests"))]
            if all(text(field(t, "testHealth")) for t in tests):
                s.health = [HealthItem(id=text(field(t, "testId")) or "", name=text(field(t, "testName")) or
                                       text(field(t, "testId")) or "未命名检查", status=field(t, "testHealth")) for t in tests]
                partitions = [t.status for t in s.health if t.id.casefold().endswith("clusterpartition")]
                if partitions and all(v in {"green", "red", "yellow"} for v in partitions):
                    s.partitioned = any(v != "green" for v in partitions)
        detail = rows(field(health, "objectHealth.objectHealthDetail"))
        if detail is None:
            return

        degraded_kinds = {
            "reducedavailabilitywithactiverebuild", "reducedavailabilitywithnorebuild",
            "reducedavailabilitywithnorebuilddelaytimer", "reducedavailabilitywithpausedrebuild",
            "reducedavailabilitywithpolicypending", "reducedavailabilitywithpolicypendingfailed",
        }
        non_degraded_kinds = {
            "healthy", "datamove", "nonavailabilityrelatedreconfig", "nonavailabilityrelatedincompliance",
            "nonavailabilityrelatedincompliancewithpausedrebuild", "nonavailabilityrelatedincompliancewithpolicypending",
            "nonavailabilityrelatedincompliancewithpolicypendingfailed",
            "nonavailabilityrelatedincompliancewithrebuild",  # Keep accepting the existing compatibility spelling.
        }
        # Client-side remote accessibility does not report the server's actual object health.
        unverified_kinds = {"remoteaccessible", "vsanobjecthealthstate_unknown"}
        kinds = {"inaccessible"} | degraded_kinds | non_degraded_kinds | unverified_kinds
        by_state = []
        for row in detail:
            name = text(field(row, "health"))
            kind = name.casefold().replace("-", "") if name else None
            count = integer(field(row, "numObjects"))
            if kind not in kinds or count is None or (kind in unverified_kinds and count > 0):
                return
            by_state.append((kind, count, row))

        s.inaccessible = sum(count for kind, count, _ in by_state if kind == "inaccessible")
        affected = [(count, row) for kind, count, row in by_state if kind in degraded_kinds]
        s.degraded = sum(count for count, _ in affected)
        identifiers = [rows(field(row, "objUuids", [] if count == 0 else None)) for count, row in affected]
        if all(ids is not None and len(ids) == count and all(text(uuid) for uuid in ids)
               for (count, _), ids in zip(affected, identifiers)):
            flat = [uuid for ids in identifiers for uuid in ids]
            if len(set(flat)) == len(flat) == s.degraded:
                s.degraded_ids = flat
        # Cached aggregate health does not prove per-disk component redundancy.

    @staticmethod
    def _read_host(s, native, host_vms, mos, capture, secrets, *, prefix=None):
        ident = identifier(native)
        key = prefix or f"host.{ident}."
        runtime = capture(key + "runtime", "HostSystem.runtime", lambda: native.runtime)
        cfg = capture(key + "config", "HostSystem.config", lambda: native.config)
        hardware = capture(key + "hardware", "HostSystem.hardware.systemInfo", lambda: native.hardware.systemInfo)
        manager = capture(key + "manager", "HostSystem.configManager", lambda: native.configManager)
        connection = text(field(runtime, "connectionState"))
        vm_states = capture(key + "vm_power", "VirtualMachine.runtime.powerState", lambda: [
            (vm.name, text(field(vm, "runtime.powerState"))) for vm in host_vms] if host_vms is not None else None)
        running = [name for name, state in vm_states if state == "poweredOn"] if vm_states is not None and all(state for _, state in vm_states) else None
        # HostRuntimeInfo reports the maintenance bit, not which vSAN action was requested.
        host = Host(id=ident, name=native.name, uuid=text(field(hardware, "uuid")),
                    version=text(field(cfg, "product.version")), build=text(field(cfg, "product.build")),
                    connected=connection == "connected" if connection else None,
                    maintenance=boolean(field(runtime, "inMaintenanceMode")), lockdown=text(field(cfg, "lockdownMode")),
                    nested=nested_model(field(hardware, "model")),
                    running_vms=running, vm_migration_possible=True if running == [] else None,
                    auto_claim=boolean(field(cfg, "vsanHostConfig.storageInfo.autoClaimStorage")))
        luns = capture(key + "inventory", "HostSystem.config.storageDevice.scsiLun", lambda: rows(field(cfg, "storageDevice.scsiLun")))
        storage, vsan = field(manager, "storageSystem"), field(manager, "vsanSystem")
        ext = capture(key + "groups", "QueryDiskMappings bound to HostSystem", lambda: rows(query(mos.get("disk"), "QueryDiskMappings", host=native)))
        local = rows(field(cfg, "vsanHostConfig.storageInfo.diskMapInfo"))
        if not local:
            older = rows(field(cfg, "vsanHostConfig.storageInfo.diskMapping"))
            if older is not None:
                local = older
        quals = capture(key + "qualification", "HostVsanSystem.QueryDisksForVsan", lambda: rows(query(vsan, "QueryDisksForVsan")))
        boot = capture(key + "boot", "HostBootDeviceSystem.QueryBootDevices", lambda: query(field(manager, "bootDeviceSystem"), "QueryBootDevices"))
        paths = list(dict.fromkeys(d for lun in luns or [] if (d := text(field(lun, "devicePath")))))
        parts = capture(key + "partitions", "RetrieveDiskPartitionInfo (inventory paths)",
                        lambda: rows(query(storage, "RetrieveDiskPartitionInfo", devicePath=paths)) if paths else None)
        mounts = capture(key + "mounts", "HostStorageSystem.fileSystemVolumeInfo.mountInfo",
                         lambda: rows(field(storage, "fileSystemVolumeInfo.mountInfo")))
        rdm = capture(key + "rdm", "VirtualMachine.config.hardware.device.backing",
                      lambda: LiveReader._rdm_refs(host_vms))
        host.disks, host.groups = inventory(luns, local, ext, quals, parts, mounts, rdm, boot, secrets)
        status = capture(key + "vsan_node", NODE_SOURCE, lambda: query(vsan, "QueryHostStatus"))
        host.vsan_cluster_uuid = text(field(status, "uuid"))
        host.vsan_node_uuid = _node_uuid(status)
        if status is not None and host.vsan_node_uuid is None:
            s.evidence[key + "vsan_node"].state = "missing"
            s.evidence[key + "vsan_node"].reason = "未取得独立于集群 UUID 的 nodeUuid"
        return host

    @staticmethod
    def _rdm_refs(vms):
        if vms is None:
            return None
        result = []
        for vm in vms:
            devices = rows(field(vm, "config.hardware.device"))
            if devices is None:
                return None
            for device in devices:
                backing = field(device, "backing")
                if isinstance(backing, vim.vm.device.VirtualDisk.RawDiskMappingVer1BackingInfo) or field(backing, "lunUuid"):
                    refs = [v for attr in ("deviceName", "lunUuid") if (v := text(field(backing, attr)))]
                    if not refs:
                        return None
                    result.extend(refs)
        return result

    def _read_policies(self, s, service, vms, inventory_known, context, capture):
        def read():
            if not inventory_known:
                return None
            if not vms:
                return []
            if self.pbm_factory is None or "" in vms:
                return None
            counts = {key: [] for key in vms}
            with self.pbm_factory(service, self.address, context, self.timeout) as manager:
                for status in ("compliant", "nonCompliant", "outOfDate", "notApplicable", "unknown"):
                    result = rows(query(manager, "QueryByRollupComplianceStatus", status=status))
                    if result is None:
                        return None
                    for ref in result:
                        if field(ref, "key") in vms:
                            counts[field(ref, "key")].append(status)
            if not all(len(states) == 1 and states[0] in {"compliant", "nonCompliant", "notApplicable"} for states in counts.values()):
                return None
            return [vms[key].name for key, states in counts.items() if states == ["nonCompliant"]]
        s.policy_noncompliant = capture("policy", "PBM 缓存 VM rollup", read)
        if s.policy_noncompliant is not None:
            s.policy_scope = "已读取的虚拟机缓存合规汇总"

    def read_estimates(self, cluster_id, host_id, expected_environment):
        """Read cached, scoped estimates only. Never run a resource-check task."""
        with self._session() as (service, content, about, context, secrets):
            environment = self.address, text(field(about, "instanceUuid")).casefold(), cluster_id
            if environment != tuple(expected_environment):
                raise ReadError("预估读取的 vCenter 或集群与当前选择不一致")
            matches = [c for c in _clusters(content.rootFolder) if identifier(c) == cluster_id]
            if len(matches) != 1:
                raise ReadError("预估目标集群未能唯一识别")
            cluster = matches[0]
            hosts = rows(cluster.host) or []
            identities = [identifier(host) for host in hosts]
            if identities.count(host_id) != 1:
                raise ReadError("预估目标主机未能唯一识别")
            try:
                nodes = [_node_uuid(query(host.configManager.vsanSystem, "QueryHostStatus")) for host in hosts]
            except Exception as exc:
                raise ReadError(clean(f"vSAN 节点 UUID 读取失败 · {type(exc).__name__} · {exc}", secrets)) from None
            if issue := node_uuid_issue(nodes):
                raise ReadError(issue)
            node_uuid = nodes[identities.index(host_id)]
            mos = self.vsan_factory(service, address=self.address, ssl_context=context, timeout=self.timeout)
            try:
                result = {}
                for mode in MODES:
                    source = RESOURCE_SOURCE
                    try:
                        spec = resource_spec(node_uuid, mode)
                        status = query(mos.get("estimate"), "GetResourceCheckStatus", cluster=cluster, resourceCheckSpec=spec)
                        result[mode] = self._estimate(status, source)
                    except Exception as exc:
                        result[mode] = Estimate(source=source, reason=clean(f"{type(exc).__name__} · {exc}", secrets))
                return result
            finally:
                for stub in {id(stub): stub for item in mos.values() if (stub := field(item, "_stub")) is not None}.values():
                    stub.DropConnections()

    @staticmethod
    def _estimate(status, source):
        result = field(status, "result")
        ts = field(result, "timestamp")
        if (field(status, "status") not in RESOURCE_COMPLETED or not isinstance(ts, datetime) or ts.tzinfo is None
                or not 0 <= (datetime.now(UTC) - ts).total_seconds() <= 900):
            return Estimate(source=source, reason="未读到 15 分钟内的匹配预估，请在 vCenter 完成数据迁移预检")
        health = text(field(result, "status"))
        inaccessible = rows(field(result, "inaccessibleObjects"))
        total, used = integer(field(result, "postOperationCapacity")), integer(field(result, "postOperationUsedCapacity"))
        remaining = total - used if total is not None and used is not None and total >= used else None
        threshold = field(result, "capacityThreshold")
        yellow = integer(field(threshold, "yellowValue"), positive=True)
        below_reserve = (used * 100 > total * yellow if remaining is not None and total > 0
                         and yellow is not None and yellow <= 100 and field(threshold, "enabled") is True else None)
        return Estimate(feasible=False if health == "red" or inaccessible else
                        True if health in {"green", "yellow"} and inaccessible == [] else None,
                        bytes_to_move=integer(field(result, "dataToMove")), free_after=remaining, below_reserve=below_reserve,
                        degraded=rows(field(result, "nonCompliantObjects")), single_copy=None,
                        reason="资源检查阻断或预计对象不可访问" if health == "red" or inaccessible else
                        "单副本及预计耗时未读到", source=source, generated_at=ts.isoformat(), result_status=health)
