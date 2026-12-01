"""Read-only vCenter/ESXi collector. Every observation carries its source."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from copy import deepcopy
from contextlib import contextmanager
from http.cookies import SimpleCookie
import base64
import ipaddress
import json
import re
import socket
import time
from typing import Callable
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from vstacklens.collection.tls_policy import create_ssl_context

from ..model import Snapshot, clean, now
from ..read_status import RETRY_DELAY_SECONDS, is_critical_read
from .guard import query
from .normalize import base, cached_health, cpu_vendor, derived_health, effective_policy, field, groups, identifier, identity, license_info, nic_teaming, plain, resync, runtime, text, vlan_id
from .powercli import PowerCli, flatten_driver_info, ping_reply, received_packets


@dataclass(repr=False)
class Credentials:
    server: str
    username: str
    password: str


class Cancelled(RuntimeError):
    pass


class _StopCollection(RuntimeError):
    """The failed section is already recorded in the snapshot."""


def endpoint(value: str) -> str:
    value = value.strip()
    parsed = urlsplit(value if "://" in value else "https://" + value)
    if parsed.scheme != "https" or parsed.username or parsed.password or not parsed.hostname:
        raise ValueError("服务器需为 HTTPS 地址或主机名，不能包含账号密码")
    return parsed.hostname


def explanation(exc: Exception) -> str:
    name = type(exc).__name__.lower()
    if "invalidlogin" in name:
        return "账号或密码不正确"
    if "nopermission" in name or isinstance(exc, PermissionError):
        return "账号没有此项读取权限"
    if "ssl" in name or "certificate" in name:
        return "TLS／证书连接失败"
    if isinstance(exc, socket.gaierror):
        return "服务器名称无法解析"
    if isinstance(exc, (OSError, TimeoutError, ConnectionError)):
        return "管理网络不可达或连接超时"
    if isinstance(exc, Cancelled):
        return "用户取消了读取"
    return "接口或属性未返回有效结果，请核对版本、权限和服务状态"


def resolve_local(hostname: str, address: str) -> dict:
    forward, reverse, errors = [], [], []
    try:
        forward = sorted({v[4][0] for v in socket.getaddrinfo(hostname, None, family=socket.AF_INET)})
    except (OSError, ValueError) as exc:
        errors.append(f"正向解析 {type(exc).__name__}: {exc}")
    try:
        reverse_name, aliases, _ = socket.gethostbyaddr(address)
        reverse = [reverse_name, *aliases]
    except (OSError, ValueError) as exc:
        errors.append(f"反向解析 {type(exc).__name__}: {exc}")
    return {"source": "本机解析", "forward": forward, "reverse": reverse,
            "consistent": not errors and address in forward and hostname.rstrip(".").lower() in {v.rstrip('.').lower() for v in reverse},
            "message": "本机无法解析（仅作提示，不代表客户 DNS 状态）" if errors else "本机解析已完成（仅作提示）", "errors": errors}


class LiveReader:
    def __init__(self, credentials: Credentials, *, progress: Callable[[str, int, int], None] | None = None,
                 cancelled: Callable[[], bool] | None = None, timeout: float = 15, connector=None, disconnector=None,
                 powercli: PowerCli | None = None, sleep=None):
        self.credentials = credentials
        self.progress = progress or (lambda message, current, total: None)
        self.cancelled = cancelled or (lambda: False)
        self.timeout = timeout
        self._sleep = sleep or time.sleep
        if connector is None or disconnector is None:
            from pyVim.connect import SmartConnect, Disconnect
            connector, disconnector = connector or SmartConnect, disconnector or Disconnect
        self.connector, self.disconnector = connector, disconnector
        self.powercli = powercli or PowerCli(cancelled=self.cancelled)
        self._secrets = (credentials.password,)
        self._si = self._content = None
        self._inventory = []
        self._dvs = {}
        self._pgs = {}
        self._vsan_stubs = []
        self._collection_scope = None

    def _stop(self):
        if self.cancelled():
            raise Cancelled("读取已取消")

    def _capture(self, s: Snapshot, key: str, sources: list[str], callback):
        self._stop()
        self.progress("读取 " + key, 0, 0)
        def fetch():
            value = callback()
            if value is None:
                raise RuntimeError("接口未返回可核实的数据")
            return value
        try:
            value = self._retry_read(key, fetch)
            s.put(key, clean(value, self._secrets), *sources)
            return value
        except (Cancelled, _StopCollection):
            raise
        except Exception as exc:
            s.failed(key, sources, clean(f"{type(exc).__name__}: {exc}", self._secrets), explanation(exc))
            if self._collection_scope == "focused" or self._collection_scope == "full" and is_critical_read(key):
                raise _StopCollection from None
            return None

    def _retry_read(self, area, callback):
        try:
            return callback()
        except (Cancelled, _StopCollection):
            raise
        except Exception:
            self._stop()
            self.progress(f"{area} 未读到，{RETRY_DELAY_SECONDS} 秒后重读一次", 0, 0)
            self._sleep(RETRY_DELAY_SECONDS)
            self._stop()
            return callback()

    def _connect(self, server: str, username: str, password: str):
        self._stop()
        service = self.connector(host=endpoint(server), user=username, pwd=password,
                                 sslContext=create_ssl_context(), httpConnectionTimeout=self.timeout)
        try:
            return service, query(service, "RetrieveContent")
        except BaseException:
            self.disconnector(service)
            raise

    def _objects(self, content, types):
        view = query(content.viewManager, "CreateContainerView", content.rootFolder, types, True)
        try:
            return list(view.view)
        finally:
            query(view, "Destroy")

    def _open_new_host(self, address, password):
        from pyVmomi import vim

        def open_session():
            service, content = self._connect(address, "root", password)
            try:
                hosts = self._objects(content, [vim.HostSystem])
                if len(hosts) != 1:
                    raise RuntimeError("直连 ESXi 未返回唯一 HostSystem")
                return service, hosts[0], hosts[0].name
            except BaseException:
                self.disconnector(service)
                raise

        return self._retry_read(f"新主机 {address} 的直连读取", open_session)

    def _open_vcenter(self):
        return self._retry_read(
            f"vCenter {self.credentials.server} 的连接",
            lambda: self._connect(self.credentials.server, self.credentials.username, self.credentials.password),
        )

    @staticmethod
    def _datacenter(obj):
        from pyVmomi import vim
        while obj is not None:
            if isinstance(obj, vim.Datacenter):
                return obj
            obj = getattr(obj, "parent", None)
        return None

    def _discover_connected(self, s: Snapshot):
        from pyVmomi import vim
        content = self._content
        about = self._capture(s, "vc.about", ["ServiceInstance.content.about"], lambda: {
            "version": content.about.version, "build": content.about.build, "instance_uuid": content.about.instanceUuid,
            "address": self.credentials.server, "api_version": content.about.apiVersion})
        self._capture(s, "vc.product", ["ServiceContent.about.name/fullName（产品名称，不等同服务器名称）"], lambda: {
            "product_name": field(content.about, "name"), "product_full_name": field(content.about, "fullName"),
            "server_name": None, "server_name_note": "未单独读取到可靠的服务器名称；使用地址和 instanceUuid 核实目标"})
        match = re.fullmatch(r"(7|8)\.0(?:\.([0-3]))?", str((about or {}).get("version", "")))
        if not match:
            self._inventory = []
            s.put("vc.support", {"supported": False, "reason": "本批仅支持 vCenter 7.0、8.0（至 U3），不能继续"}, "ServiceInstance.content.about.version")
            return
        s.put("vc.support", {"supported": True}, "ServiceInstance.content.about.version")
        types = [vim.Datacenter, vim.ClusterComputeResource, vim.HostSystem, vim.VirtualMachine, vim.DistributedVirtualSwitch, vim.dvs.DistributedVirtualPortgroup]
        self._inventory = self._retry_read("vCenter 清单", lambda: self._objects(content, types))
        def inventory():
            rows = []
            for dc in (o for o in self._inventory if isinstance(o, vim.Datacenter)):
                rows.append({"id": identifier(dc), "name": dc.name, "clusters": [
                    {"id": identifier(c), "name": c.name, "host_count": len(c.host), "vsan_enabled": field(c.configurationEx, "vsanConfigInfo.enabled")}
                    for c in self._inventory if isinstance(c, vim.ClusterComputeResource) and self._datacenter(c) == dc]})
            return {"datacenters": rows, "vmks": []}
        self._capture(s, "vc.inventory", ["Datacenter.name", "ClusterComputeResource.name,host,configurationEx.vsanConfigInfo.enabled,parent"], inventory)

    def discover(self) -> Snapshot:
        s = Snapshot({"mode": "live", "vcenter": self.credentials.server, "username": self.credentials.username})
        self._collection_scope = "full"
        try:
            self._si, self._content = self._open_vcenter()
            self._discover_connected(s)
        except _StopCollection:
            pass
        except Exception as exc:
            s.failed("vc.about", ["SmartConnect / RetrieveContent / inventory"], clean(f"{type(exc).__name__}: {exc}", self._secrets), explanation(exc))
        finally:
            self._collection_scope = None
            if self._si:
                self.disconnector(self._si)
            for stub in self._vsan_stubs:
                stub.DropConnections()
            self._vsan_stubs.clear()
            self._si = self._content = None
        return s

    def read(self, cluster: str, new_host: str = "", new_password: str = "") -> Snapshot:
        from pyVmomi import vim
        self._secrets = (self.credentials.password, new_password)
        s = Snapshot({"mode": "live", "vcenter": self.credentials.server, "username": self.credentials.username, "cluster": cluster, "new_host": new_host})
        new_service = None
        self._collection_scope = "full"
        try:
            self._si, self._content = self._open_vcenter()
            self._discover_connected(s)
            if s.get("vc.support", {}).get("supported") is False:
                return s
            def matching_clusters():
                return [obj for obj in self._inventory if isinstance(obj, vim.ClusterComputeResource)
                        and (identifier(obj) == cluster or obj.name == cluster)]

            candidates = self._retry_read("vCenter 目标集群筛选", matching_clusters)
            if len(candidates) != 1:
                raise ValueError("目标集群不存在、名称不唯一或无读取权限，请使用集群标识")
            target = candidates[0]
            s.origin["cluster_id"] = identifier(target)
            hosts = self._retry_read("集群主机清单", lambda: list(target.host))
            s.put("cluster.host_ids", [identifier(host) for host in hosts], "ClusterComputeResource.host")
            self._capture(s, "vc.time", ["ServiceInstance.CurrentTime"], lambda: plain(query(self._si, "CurrentTime")))
            self._capture(s, "vc.evc_modes", ["ServiceInstance.capability.supportedEVCMode"], lambda: plain(self._si.capability.supportedEVCMode))
            self._dvs_indexes(s)
            for index, host in enumerate(hosts, 1):
                prefix = "host." + identifier(host)
                host_name = self._capture(s, prefix + ".name", ["HostSystem.name"], lambda: host.name)
                self.progress(f"读取现有节点 {host_name}", index, len(hosts))
                self._host(s, host, prefix, self.credentials, host_name)
            self._all_vmk_addresses(s)
            try:
                mos = self._retry_read("vSAN 查询对象", lambda: self._vsan_objects(s))
            except (Cancelled, _StopCollection):
                raise
            except Exception as exc:
                s.failed("vc.vsan_api", ["GET /sdk/vsanServiceVersions.xml; vsanapiutils.GetVsanVcMos"],
                         clean(f"{type(exc).__name__}: {exc}", self._secrets), explanation(exc))
                return s
            self._cluster(s, target, hosts, mos)
            self._licenses(s, target)
            self._capture(s, "cluster.vlcm", ["REST session login/logout; GET /api/esx/settings/clusters/{cluster}/enablement/software"], lambda: self._vlcm(identifier(target)))
            self._capture(s, "cluster.policies", ["PBM RetrieveContent / QueryByRollupComplianceStatus (cached)"], lambda: self._policies(target))
            if new_host:
                try:
                    new_service, new_native, native_name = self._open_new_host(new_host, new_password)
                    s.put("new.connection", {"connected": True, "address": new_host, "username": "root", "host_id": identifier(new_native)}, "ESXi SmartConnect / RetrieveContent / HostSystem")
                    self._host(s, new_native, "new", Credentials(new_host, "root", new_password), native_name)
                    self._capture(s, "new.ownership", ["HostSystem.summary.managementServerIp,hardware.systemInfo.uuid,parent,vm; vCenter inventory"], lambda: self._ownership(new_native, target))
                    self._new_license(s)
                    self._capture(s, "new.cpu_features", ["HostSystem.config.featureCapability,summary.maxEVCModeKey; ServiceInstance.capability.supportedEVCMode"], lambda: self._evc(new_native, target, self._si.capability.supportedEVCMode))
                    self._read_current_dns(s, new_host)
                except (Cancelled, _StopCollection):
                    raise
                except Exception as exc:
                    s.failed("new.connection", ["ESXi SmartConnect / RetrieveContent"], clean(f"{type(exc).__name__}: {exc}", self._secrets), explanation(exc))
        except _StopCollection:
            pass
        except Exception as exc:
            key = "read.cancelled" if isinstance(exc, Cancelled) else "read.failed"
            s.failed(key, ["LiveReader.read"], clean(f"{type(exc).__name__}: {exc}", self._secrets), explanation(exc))
        finally:
            self._collection_scope = None
            if new_service:
                self.disconnector(new_service)
            if self._si:
                self.disconnector(self._si)
            for stub in self._vsan_stubs:
                stub.DropConnections()
            self._vsan_stubs.clear()
            self._si = self._content = None
        return s

    def read_actual_hostname(self, address, password, host_uuid):
        """Query the hostname through ESXCLI on the UUID-checked ESXi endpoint."""
        if not password:
            raise ValueError("本次会话没有 ESXi 直连凭据")
        parsed = urlsplit(address if "://" in address else "https://" + address)
        data = self.powercli.run(endpoint(address), "root", password, "", "", "hostname",
                                 host_uuid=host_uuid, port=parsed.port or 443)
        if isinstance(data, list) and len(data) == 1:
            data = data[0]
        fields = {str(key).casefold().replace(" ", ""): value for key, value in data.items()} if isinstance(data, dict) else {}
        hostname, domain = fields.get("hostname"), fields.get("domainname")
        fqdn = fields.get("fullyqualifieddomainname")
        if isinstance(hostname, str) and hostname and domain is None and isinstance(fqdn, str):
            if fqdn.casefold() == hostname.casefold():
                domain = ""
            elif fqdn.casefold().startswith(hostname.casefold() + "."):
                domain = fqdn[len(hostname) + 1:]
        if not isinstance(hostname, str) or not hostname.strip() or not isinstance(domain, str):
            raise ValueError("ESXCLI 未返回可核实的主机名和域名")
        return {"hostname": hostname.strip(), "domain": domain.strip()}

    def resolve_planned_dns(self, snapshot: Snapshot, plan: dict):
        """Only the operator machine resolver; no ESXi/vCenter write or ping."""
        from ..planning.preparation import fqdn
        name, address = fqdn(plan), endpoint(plan.get("new_host", ""))
        def resolve():
            if not name:
                return {"hostname":name,"address":address,"consistent":False,"message":"未填写规划主机名；本机解析仅作提示，请在客户 DNS 验证"}
            return {**resolve_local(name,address),"hostname":name,"address":address}
        self._capture(snapshot,"new.dns_resolution",["按规划主机名／域名 socket.getaddrinfo；按管理 IP gethostbyaddr；仅作提示"],resolve)
        return snapshot

    def _read_current_dns(self, snapshot, address):
        if snapshot.known("new.base"):
            current = snapshot.get("new.base")
            name = ".".join(current[key] for key in ("hostname", "domain") if current.get(key))
            self._capture(snapshot, "new.dns_resolution", ["本机 socket.getaddrinfo/gethostbyaddr，仅提示"],
                          lambda: resolve_local(name, endpoint(address)))

    def _vsan_objects(self, s):
        import vsanapiutils
        from pyVmomi import VmomiSupport
        from xml.etree import ElementTree
        # The bundled GetLatestVmodlVersion modifies the global SSL factory.
        # Perform the same XML namespace negotiation with an explicit context.
        with urlopen("https://" + endpoint(self.credentials.server) + "/sdk/vsanServiceVersions.xml", context=create_ssl_context(), timeout=self.timeout) as response:
            root = ElementTree.fromstring(response.read())
        local = VmomiSupport.newestVersions.GetName("vsan")
        namespaces = [element for element in root.iter("namespace") if element.findtext("name") == "urn:vsan"]
        version = next((vsanapiutils.getVsanVersionFromNamespace(element.text, local)
                        for namespace in namespaces for element in namespace.iter("version")
                        if element.text and vsanapiutils.getVsanVersionFromNamespace(element.text, local)), None)
        if not version or not version.startswith("vsan.version."):
            raise RuntimeError("目标未返回可协商的 vSAN VMODL 版本")
        objects = vsanapiutils.GetVsanVcMos(self._si._stub, context=create_ssl_context(), version=version)
        self._vsan_stubs = list({id(obj._stub): obj._stub for obj in objects.values()}.values())
        s.origin["vsan_api_version"] = version
        s.put("vc.vsan_version", version, "GET /sdk/vsanServiceVersions.xml; vsanapiutils.getVsanVersionFromNamespace")
        return objects

    def read_new_host(self, snapshot: Snapshot, new_host: str, password: str, timeout: float | None = None) -> Snapshot:
        """R-11 refresh only the candidate host, preserving cluster observations."""
        from pyVmomi import vim
        from types import SimpleNamespace
        s = deepcopy(snapshot)
        s.reads = {key: value for key, value in s.reads.items() if not key.startswith("new.")}
        s.origin = {**s.origin, "mode": "live", "new_host": new_host, "partial_refresh": "new_host"}
        s.captured_at = now()
        self._secrets = (self.credentials.password, password)
        prior_timeout = self.timeout
        if timeout is not None:
            if not 1 <= timeout <= 600:
                raise ValueError("连接超时必须为 1～600 秒")
            self.timeout = timeout
        new_service = None
        self._collection_scope = "focused"
        try:
            if snapshot.get("vc.support", {}).get("supported") is False:
                raise RuntimeError("当前 vCenter 版本不在支持范围，不能继续读取新主机")
            self._si, self._content = self._open_vcenter()
            self._dvs = {row.value["uuid"]: deepcopy(row.value) for key, row in s.reads.items() if key.startswith("dvs.") and row.status == "ok" and isinstance(row.value, dict) and row.value.get("uuid")}
            for item in self._dvs.values():
                item["uplink_ports"] = {port["key"]: port["name"] for port in s.get("dvs." + item["id"] + ".uplink_ports", [])}
            self._pgs = {row.value["key"]: deepcopy(row.value) for key, row in s.reads.items() if key.startswith("portgroup.") and row.status == "ok" and isinstance(row.value, dict) and row.value.get("key")}
            new_service, new_native, native_name = self._open_new_host(new_host, password)
            s.put("new.connection", {"connected": True, "address": new_host, "username": "root", "host_id": identifier(new_native)}, "ESXi SmartConnect / RetrieveContent / HostSystem（仅重读新主机）")
            self._host(s, new_native, "new", Credentials(new_host, "root", password), native_name)
            self._capture(s, "new.ownership", ["SearchIndex.FindByUuid(vmSearch=False); new HostSystem.parent,vm,summary.managementServerIp"], lambda: self._ownership_single(new_native, s))
            self._new_license(s)
            target = SimpleNamespace(summary=SimpleNamespace(currentEVCModeKey=s.get("cluster.settings", {}).get("evc")))
            self._capture(s, "new.cpu_features", ["新主机 config.featureCapability,summary.maxEVCModeKey；原快照 vc.evc_modes/cluster.settings.evc"], lambda: self._evc(new_native, target, s.get("vc.evc_modes", [])))
            self._read_current_dns(s, new_host)
        except _StopCollection:
            pass
        except Exception as exc:
            s.failed("new.connection", ["ESXi 重新连接及仅新主机读取"], clean(f"{type(exc).__name__}: {exc}", self._secrets), explanation(exc))
            if isinstance(exc, Cancelled):
                s.failed("read.cancelled", ["LiveReader.read_new_host"], "读取已取消", "用户取消了新主机读取")
        finally:
            self._collection_scope = None
            if new_service:
                self.disconnector(new_service)
            if self._si:
                self.disconnector(self._si)
            self._si = self._content = None
            self.timeout = prior_timeout
        return s

    def _ownership_single(self, new, snapshot):
        from pyVmomi import vim
        uuid = field(new.hardware, "systemInfo.uuid")
        management = field(new.summary, "managementServerIp")
        if not uuid:
            raise RuntimeError("新主机 UUID 未能读取，不能核实管理归属")
        managed = query(self._content.searchIndex, "FindByUuid", uuid=uuid, vmSearch=False)
        if managed is not None:
            parent = managed.parent
            count = len(managed.vm)
            if isinstance(parent, vim.ClusterComputeResource):
                def count_pool(pool):
                    return len(pool.vm) + sum(count_pool(child) for child in pool.resourcePool)
                # Only the candidate's placement inventory is queried, without
                # re-reading cluster configuration, health or existing hosts.
                cluster_vm_count = count_pool(parent.resourcePool)
                location = "target_cluster" if identifier(parent) == snapshot.origin.get("cluster_id", snapshot.get("cluster.identity", {}).get("id")) else "other_cluster" if cluster_vm_count else "empty_cluster"
            else:
                cluster_vm_count = count
                location = "standalone"
            return {"owner": "this", "location": location, "management_server_ip": management, "inventory_host_id": identifier(managed), "cluster_id": identifier(parent) if isinstance(parent, vim.ClusterComputeResource) else "", "cluster_vm_count": cluster_vm_count}
        if not management:
            return {"owner": "none", "location": "standalone", "management_server_ip": "", "inventory_host_id": "", "cluster_vm_count": len(new.vm)}
        vc_ips = {row[4][0] for row in socket.getaddrinfo(endpoint(self.credentials.server), None)}
        return {"owner": "unknown" if management in vc_ips else "other", "location": "unknown", "management_server_ip": management, "inventory_host_id": "", "cluster_vm_count": len(new.vm)}

    def _dvs_indexes(self, s):
        from pyVmomi import vim
        self._dvs, self._pgs = {}, {}
        for obj in sorted(self._inventory, key=lambda value: not isinstance(value, vim.DistributedVirtualSwitch)):
            if isinstance(obj, vim.DistributedVirtualSwitch):
                def switch():
                    cfg = obj.config
                    return {"id": identifier(obj), "uuid": obj.uuid, "name": obj.name, "version": field(cfg, "productInfo.version"),
                            "mtu": field(cfg, "maxMtu"), "uplink_names": field(cfg, "uplinkPortPolicy.uplinkPortName", []), "raw": plain(cfg.defaultPortConfig)}
                row = self._capture(s, "dvs." + identifier(obj), ["DistributedVirtualSwitch.uuid,name,config.productInfo.version,maxMtu,uplinkPortPolicy,defaultPortConfig"], switch)
                if row:
                    def ports():
                        return [{"key": p.key, "name": field(p, "config.name")} for p in query(obj, "FetchPorts", criteria=vim.dvs.PortCriteria(uplinkPort=True))]
                    port_rows = self._capture(s, "dvs." + identifier(obj) + ".uplink_ports", ["DistributedVirtualSwitch.FetchDVPorts(criteria.uplinkPort=True): key,config.name"], ports)
                    row["uplink_ports"] = {p["key"]: p["name"] for p in port_rows or []}
                    self._dvs[row["uuid"]] = row
            elif isinstance(obj, vim.dvs.DistributedVirtualPortgroup):
                def group():
                    cfg = obj.config
                    inherited = self._dvs.get(cfg.distributedVirtualSwitch.uuid, {}).get("raw", {})
                    effective = effective_policy(plain(cfg.defaultPortConfig), inherited)
                    return {"key": obj.key, "name": obj.name, "dvs_uuid": cfg.distributedVirtualSwitch.uuid,
                            "vlan": vlan_id(effective.get("vlan")), "port_config": effective, "raw_port_config": plain(cfg.defaultPortConfig)}
                row = self._capture(s, "portgroup." + identifier(obj), ["DistributedVirtualPortgroup.key,name,config.distributedVirtualSwitch,defaultPortConfig"], group)
                if row:
                    self._pgs[row["key"]] = row

    def _network(self, host, hints):
        config = host.config
        info = config.network
        native_pnics = list(field(info, "pnic", []))
        pnic_keys = {text(n, "key"): text(n, "device") for n in native_pnics}
        switches, portgroups = [], {}
        pci_devices = {text(d, "id"): text(d, "deviceName") for d in field(host.hardware, "pciDevice", [])}
        for sw in field(info, "vswitch", []):
            devices = [pnic_keys.get(k, k) for k in field(sw, "pnic", [])]
            devices = list(field(sw, "spec.bridge.nicDevice", devices))
            mapping = {n: f"uplink{i + 1}" for i, n in enumerate(devices)}
            teaming = nic_teaming(field(sw, "spec.policy.nicTeaming"), mapping)
            uplinks = [{"name": mapping[n], "nic": n, "role": "standby" if mapping[n] in teaming["standby"] else "active" if mapping[n] in teaming["active"] else "unused"} for n in devices]
            group_rows = []
            for pg in field(info, "portgroup", []):
                if field(pg, "spec.vswitchName") != sw.name:
                    continue
                pg_policy = field(pg, "computedPolicy.nicTeaming") or field(pg, "spec.policy.nicTeaming")
                row = {"name": field(pg, "spec.name"), "vlan": field(pg, "spec.vlanId"), "teaming": nic_teaming(pg_policy, mapping) if pg_policy else teaming}
                group_rows.append(row)
                portgroups[row["name"]] = {**row, "switch": sw.name, "switch_type": "vss"}
            switches.append({"name": sw.name, "type": "vss", "id": sw.name, "version": None, "mtu": field(sw, "mtu"), "uplinks": uplinks, "teaming": teaming, "portgroups": group_rows})
        for proxy in field(info, "proxySwitch", []):
            uuid = text(proxy, "dvsUuid")
            dvs = self._dvs.get(uuid, {})
            specs = field(proxy, "spec.backing.pnicSpec", [])
            teaming = self._dvs_teaming(dvs.get("raw", {}))
            uplinks = []
            for spec in specs:
                name = dvs.get("uplink_ports", {}).get(text(spec, "uplinkPortKey"))
                role = "active" if name in teaming["active"] else "standby" if name in teaming["standby"] else "unused" if name else None
                uplinks.append({"name": name, "port_key": field(spec, "uplinkPortKey"), "nic": text(spec, "pnicDevice"), "role": role})
            group_rows = []
            for pg in self._pgs.values():
                if pg["dvs_uuid"] != uuid:
                    continue
                row = {"name": pg["name"], "vlan": pg["vlan"], "teaming": self._dvs_teaming(pg.get("port_config", {}))}
                group_rows.append(row)
                portgroups[pg["key"]] = {**row, "switch": dvs.get("name") or text(proxy, "dvsName"), "switch_type": "vds"}
            switches.append({"name": dvs.get("name") or text(proxy, "dvsName"), "id": dvs.get("id"), "type": "vds", "version": dvs.get("version"),
                             "mtu": field(proxy, "mtu", dvs.get("mtu")), "uplinks": uplinks, "teaming": teaming, "portgroups": group_rows,
                             "uplink_mapping_evidence": "pnicSpec.uplinkPortKey → FetchDVPorts.key/config.name",
                             "uplink_mapping_complete": all(u.get("name") for u in uplinks)})
        services = {}
        for cfg in field(config, "virtualNicManagerInfo.netConfig", []):
            role = text(cfg, "nicType").lower()
            for selected in field(cfg, "selectedVnic", []):
                services.setdefault(str(selected).split("-")[-1], []).append(role)
        for port in field(config, "vsanHostConfig.networkInfo.port", []):
            services.setdefault(text(port, "device"), []).append("vsan")
        stacks = {text(stack, "key"): stack for stack in field(info, "netStackInstance", [])}
        vmks = []
        for vmk in field(info, "vnic", []):
            spec = vmk.spec
            pg_key = field(spec, "distributedVirtualPort.portgroupKey") or field(vmk, "portgroup")
            pg = portgroups.get(pg_key, {})
            stack_key = field(spec, "netStackInstanceKey", "defaultTcpipStack")
            gateway = field(spec, "ipRouteSpec.ipRouteConfig.defaultGateway")
            if gateway is None:
                gateway = field(stacks.get(stack_key), "ipRouteConfig.defaultGateway")
            if gateway is None and stack_key == "defaultTcpipStack":
                gateway = field(info, "ipRouteConfig.defaultGateway", "")
            vmks.append({"device": vmk.device, "roles": sorted(set(services.get(vmk.device, []))), "ip": field(spec, "ip.ipAddress"), "mask": field(spec, "ip.subnetMask"),
                         "gateway": gateway, "tcpip_stack": stack_key, "mtu": field(spec, "mtu"), "portgroup": pg.get("name", pg_key), "switch": pg.get("switch"), "switch_type": pg.get("switch_type"), "vlan": pg.get("vlan")})
        management_switches = {v["switch"] for v in vmks if "management" in v["roles"]}
        pnics = []
        for n in native_pnics:
            attached = next((sw for sw in switches if any(u["nic"] == n.device for u in sw["uplinks"])), None)
            hint = next((h for h in hints or [] if field(h, "device") == n.device), None)
            cdp = field(hint, "connectedSwitchPort")
            lldp = field(hint, "lldpInfo")
            parameters = {text(p, "key").lower(): field(p, "value") for p in field(lldp, "parameter", [])}
            neighbor = {"switch": field(cdp, "devId") or parameters.get("system name") or field(lldp, "chassisId"), "port": field(cdp, "portId") or field(lldp, "portId"), "vlan": field(cdp, "vlan")}
            pnics.append({"device": n.device, "link_up": field(n, "linkSpeed") is not None, "speed_mbps": field(n, "linkSpeed.speedMb"), "mac": field(n, "mac"),
                          "driver": field(n, "driver"), "driver_version": field(n, "driverVersion"), "firmware": field(n, "firmwareVersion"), "pci": field(n, "pci"),
                          "model": pci_devices.get(text(n, "pci")), "switch": attached["name"] if attached else "", "management": bool(attached and attached["name"] in management_switches),
                          "neighbor": neighbor if neighbor.get("switch") or neighbor.get("port") else None})
        return {"pnics": pnics, "switches": switches, "vmks": vmks}

    @staticmethod
    def _dvs_teaming(port):
        policy = field(port, "uplinkTeamingPolicy", {})
        return {"policy": field(policy, "policy.value"), "active": field(policy, "uplinkPortOrder.activeUplinkPort", []), "standby": field(policy, "uplinkPortOrder.standbyUplinkPort", []), "unused": []}

    def _host(self, s, host, prefix, credentials, host_name):
        p = prefix + "."
        self._capture(s, p + "identity", ["HostSystem.name,hardware.systemInfo,cpuPkg,cpuInfo,memorySize; config.product"], lambda: identity(host))
        self._capture(s, p + "runtime", ["HostSystem.runtime.connectionState,inMaintenanceMode; config.lockdownMode; vm.name"], lambda: runtime(host))
        self._capture(s, p + "base", ["HostSystem.config.network.dnsConfig,dateTimeInfo.ntpConfig,service.service"], lambda: base(host))
        hints = self._capture(s, p + "neighbors", ["HostNetworkSystem.QueryNetworkHint"], lambda: plain(query(host.configManager.networkSystem, "QueryNetworkHint")))
        self._capture(s, p + "network", ["HostSystem.config.network(vswitch,portgroup,pnic,vnic,proxySwitch,netStackInstance,ipRouteConfig),virtualNicManagerInfo,vsanHostConfig.networkInfo; hardware.pciDevice; HostNetworkSystem.QueryNetworkHint"], lambda: self._network(host, hints))
        self._capture(s, p + "time", ["HostDateTimeSystem.QueryDateTime"], lambda: plain(query(host.configManager.dateTimeSystem, "QueryDateTime")))
        if prefix == "new":
            self._capture(s, "vc.time", ["ServiceInstance.CurrentTime（紧邻新主机时间采样）"], lambda: plain(query(self._si, "CurrentTime")))
        self._capture(s, p + "vsan", ["HostVsanSystem.QueryHostStatus; HostSystem.config.vsanHostConfig.enabled"], lambda: self._host_vsan(host))
        boot_info = self._capture(s, p + "boot_devices", ["HostBootDeviceSystem.QueryBootDevices: currentBootDeviceKey,bootDevices.key/description；不可用时 PowerCLI storage.core.device.list"], lambda: self._boot_info(host, credentials, host_name))
        disk_rows = self._capture(s, p + "disks", ["HostVsanSystem.QueryDisksForVsan; HostSystem.config.storageDevice.scsiLun; HostStorageSystem.RetrieveDiskPartitionInfo; fileSystemVolumeInfo; config.vsanHostConfig.storageInfo.diskMapping; HostBootDeviceSystem.QueryBootDevices"], lambda: self._disks(host, boot_info))
        self._capture(s, p + "disk_groups", ["HostSystem.config.vsanHostConfig.storageInfo.diskMapping"], lambda: groups(field(host.config, "vsanHostConfig.storageInfo.diskMapping", [])))
        def driver_read():
            result = flatten_driver_info(self.powercli.run(credentials.server, credentials.username, credentials.password, identifier(host), host_name, "drivers"))
            # SDK properties may provide newer native driver/firmware fields;
            # retain them if PowerCLI leaves individual values unavailable.
            network = s.get(p + "network", {})
            native = {n["device"]: n for n in network.get("pnics", [])}
            for row in result["nics"]:
                nic = native.get(row.get("device"), {})
                row["model"] = row.get("model") or nic.get("model")
                row["driver"] = row.get("driver") or " ".join(str(v) for v in (nic.get("driver"), nic.get("driver_version")) if v) or None
                row["firmware"] = row.get("firmware") or nic.get("firmware")
            return result
        self._capture(s, p + "drivers", ["PowerCLI Get-EsxCli -V2: network.nic.list/get, storage.san.sas.list, storage.san.fc.list; SDK PhysicalNic.driverVersion/firmwareVersion"], driver_read)

    def _boot_info(self, host, credentials, host_name):
        try:
            value = query(host.configManager.bootDeviceSystem, "QueryBootDevices")
            if value is None:
                raise RuntimeError("QueryBootDevices 未返回启动设备信息")
            return plain(value)
        except Exception as exc:
            primary_error = clean(f"QueryBootDevices 不可用：{type(exc).__name__}: {exc}", self._secrets)
        raw = self.powercli.run(credentials.server, credentials.username, credentials.password, identifier(host), host_name, "boot_devices")
        rows = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
        if not rows:
            raise RuntimeError("QueryBootDevices 不可用：" + primary_error + "；esxcli 未返回设备列表")
        return {"bootDevices": [], "currentBootDeviceKey": None, "esxcli_devices": rows,
                "primary_error": primary_error, "source": "PowerCLI Get-EsxCli -V2 → storage.core.device.list"}

    @staticmethod
    def _host_vsan(host):
        config = field(host.config, "vsanHostConfig")
        status = query(host.configManager.vsanSystem, "QueryHostStatus")
        uuid = field(status, "uuid")
        members = field(status, "memberUuid")
        enabled = field(config, "enabled")
        return {"enabled": enabled, "member": bool(uuid or members) if status is not None else None, "uuid": uuid, "status": plain(status)}

    @staticmethod
    def _disks(host, boot_info=None):
        inventory = field(host.config, "storageDevice.scsiLun")
        if inventory is None:
            raise RuntimeError("未读到主机存储设备清单")
        native = list(inventory)
        native = [d for d in native if field(d, "capacity") is not None]
        qualification = query(host.configManager.vsanSystem, "QueryDisksForVsan")
        if qualification is None:
            raise RuntimeError("未读到 vSAN 磁盘资格")
        eligibility = {field(r, "disk.canonicalName"): r for r in qualification or []}
        paths = [field(d, "devicePath") for d in native if field(d, "devicePath")]
        partitions = query(host.configManager.storageSystem, "RetrieveDiskPartitionInfo", devicePath=paths) if paths else []
        if partitions is None:
            raise RuntimeError("未读到磁盘分区")
        partitions_by_name = {field(r, "deviceName"): r for r in partitions}
        mounts = field(host.configManager.storageSystem, "fileSystemVolumeInfo.mountInfo")
        if mounts is None:
            raise RuntimeError("未取得文件系统挂载信息，不能排除 VMFS／启动盘")
        vmfs_disks = {field(extent, "diskName") for m in mounts if field(m, "volume.type") == "VMFS" for extent in field(m, "volume.extent", [])}
        claimed = {field(d, "canonicalName") for mapping in field(host.config, "vsanHostConfig.storageInfo.diskMapping", []) for d in [field(mapping, "ssd"), *field(mapping, "nonSsd", [])] if d}
        boot_key = field(boot_info, "currentBootDeviceKey")
        selected_boot = next((d for d in field(boot_info, "bootDevices", []) if field(d, "key") == boot_key), None)
        boot_text = " ".join(str(v) for v in (boot_key, field(selected_boot, "description")) if v)
        boot_match = {field(d, "canonicalName") for d in native if any(re.search(r"(?<![A-Za-z0-9_.:-])" + re.escape(str(v)) + r"(?![A-Za-z0-9_.:-])", boot_text) for v in (field(d, "canonicalName"), field(d, "devicePath")) if v)}
        boot_flags = {}
        for row in field(boot_info, "esxcli_devices", []):
            device = field(row, "Device") or field(row, "DeviceName")
            if not device:
                device = str(field(row, "DevfsPath", "")).rsplit("/", 1)[-1]
            flag = field(row, "IsBootDevice")
            if flag is None:
                flag = field(row, "Is Boot Device")
            if isinstance(flag, str) and flag.casefold() in ("true", "false"):
                flag = flag.casefold() == "true"
            if device and isinstance(flag, bool):
                boot_flags[device] = flag
        result = []
        for d in native:
            name, path = field(d, "canonicalName"), field(d, "devicePath")
            info = partitions_by_name.get(path) or partitions_by_name.get(name)
            partition_rows = field(info, "spec.partition")
            has_partitions = bool(partition_rows) if partition_rows is not None else None
            qual = eligibility.get(name)
            state = field(qual, "state")
            eligible = state == "eligible" if state is not None else None
            qualification_error = field(qual, "error")
            reason_rows = qualification_error if isinstance(qualification_error, (list, tuple)) else [qualification_error] if qualification_error else []
            reasons = [text(e, "localizedMessage") or text(e, "msg") or str(plain(e)) for e in reason_rows]
            if has_partitions:
                reasons.append("已有分区（软件不清理）")
            if name in vmfs_disks:
                reasons.append("已有 VMFS")
            if name in claimed or field(qual, "vsanUuid"):
                reasons.append("已被 vSAN 使用或有旧 vSAN 信息")
            types = [str(field(part, "type", "")).lower() for part in partition_rows or []]
            guids = [re.sub(r"[^a-z0-9]", "", str(field(part, "guid", "")).lower()) for part in partition_rows or []]
            # Be conservative: system/EFI/boot-bank/OSData markers are protected
            # even when they belong to old ESXi installations. Only a complete
            # partition table containing purely VMFS is a safe partitioned disk.
            system_partition = any(v in {"system", "systempartition", "efi", "efisystem", "bootbank", "esxosdata", "vmfsl", "vmfs-l"} for v in types) or "c12a7328f81f11d2ba4b00a0c93ec93b" in guids
            if name in boot_match or system_partition or boot_flags.get(name) is True:
                boot = True
                boot_reason = "esxcli 明确 IsBootDevice=True" if boot_flags.get(name) is True else "当前启动设备精确匹配" if name in boot_match else "分区表包含系统／EFI／BootBank／OSData 标记"
            elif boot_flags.get(name) is False:
                boot = False
                boot_reason = "esxcli 按设备标识明确 IsBootDevice=False，且未发现系统分区证据"
            elif partition_rows is not None and all(v == "vmfs" for v in types) and types:
                boot = False
                boot_reason = "完整分区表仅含 VMFS 数据分区，无系统分区"
            elif has_partitions is False:
                boot = False
                boot_reason = "完整空分区表，不包含系统／启动分区"
            elif len(boot_match) == 1 and name not in boot_match and types and all(v in {"vmfs", "none"} for v in types):
                boot = False
                boot_reason = "当前启动盘已精确匹配其他设备，本盘仅含数据／空分区"
            else:
                boot = None
                boot_reason = "启动设备键无法精确关联，分区类型不足以排除系统用途"
            if boot:
                reasons.append("启动或系统盘，禁止选用和生成清理步骤")
            if has_partitions or name in vmfs_disks or name in claimed:
                eligible = False
            if boot is True:
                eligible = False
            result.append({"id": name, "vendor": field(d, "vendor"), "model": field(d, "model"), "size_bytes": field(d, "capacity.blockSize", 0) * field(d, "capacity.block", 0),
                           "ssd": field(d, "ssd"), "serial": field(d, "serialNumber"), "local": field(d, "localDisk"), "eligible": eligible,
                           "eligibility_state": state, "reasons": reasons, "boot": boot, "partitions": has_partitions, "vmfs": name in vmfs_disks,
                           "claimed": name in claimed or bool(field(qual, "vsanUuid")), "raw_qualification": plain(qual), "partition_info": plain(info),
                           "boot_evidence": {"reason": boot_reason, "current_boot_key": boot_key, "selected_boot_device": plain(selected_boot), "esxcli_boot_flag": boot_flags.get(name), "partition_types": types, "partition_guids": guids}})
        return result

    def _all_vmk_addresses(self, s):
        from pyVmomi import vim
        def collect():
            result = []
            native_hosts = [o for o in self._inventory if isinstance(o, vim.HostSystem)]
            for index, host in enumerate(native_hosts, 1):
                self._stop()
                self.progress(f"核对 vCenter 全部主机 vmk 地址：{host.name}", index, len(native_hosts))
                for vmk in host.config.network.vnic:
                    result.append({"host_id": identifier(host), "host": host.name, "device": vmk.device,
                                   "ip": field(vmk, "spec.ip.ipAddress"), "mask": field(vmk, "spec.ip.subnetMask")})
            return {**s.get("vc.inventory", {}), "vmks": result}
        self._capture(s, "vc.inventory", ["Datacenter/Cluster inventory; all HostSystem.config.network.vnic.spec.ip"], collect)

    def _cluster(self, s, target, hosts, mos):
        from pyVmomi import vim
        cfg = self._capture(s, "cluster.raw_config", ["VsanVcClusterConfigSystem.GetConfigInfoEx (SOAP VsanClusterGetConfig)"],
                            lambda: plain(query(mos.get("vsan-cluster-config-system"), "GetConfigInfoEx", cluster=target)))
        native_cfg = cfg or {}
        def config_field(key, default=None):
            for owner in (native_cfg, native_cfg.get("defaultConfig", {}), native_cfg.get("config", {})):
                if isinstance(owner, dict) and owner.get(key) is not None:
                    return owner[key]
            return default
        def cluster_identity():
            models = [h.hardware.systemInfo.model for h in hosts]
            vm_names = [o.name for o in self._inventory if isinstance(o, vim.VirtualMachine)]
            extensions = self._content.extensionManager.extensionList
            extension_names = [" ".join((text(e, "key"), text(e, "company"), text(e, "description.label"))) for e in extensions]
            vxrail = any("vxrail" in str(v).lower() for v in [*models, *vm_names, *extension_names])
            witness_hosts = query(mos.get("vsan-stretched-cluster-system"), "GetWitnessHosts", cluster=target)
            if witness_hosts is None:
                raise RuntimeError("未返回见证主机查询结果，无法确认集群类型")
            dc = self._datacenter(target)
            version_string = s.get("vc.about", {}).get("version", "")
            esa = False if version_string.startswith("7.0") else config_field("vsanEsaEnabled")
            enabled = field(target.configurationEx, "vsanConfigInfo.enabled")
            return {"id": identifier(target), "name": target.name, "datacenter": dc.name if dc else None, "datacenter_id": identifier(dc),
                    "vsan_enabled": enabled, "vxrail": vxrail, "stretched": bool(witness_hosts) and len(hosts) > 2,
                    "two_node": len(hosts) == 2, "esa": esa, "witness_hosts": plain(witness_hosts)}
        self._capture(s, "cluster.identity", ["ClusterComputeResource.configurationEx.vsanConfigInfo.enabled,parent; HostSystem.hardware.systemInfo.model; VirtualMachine.name; ExtensionManager.extensionList; VsanVcStretchedClusterSystem.GetWitnessHosts; VsanConfigInfoEx.vsanEsaEnabled"], cluster_identity)
        def settings():
            encryption = config_field("dataEncryptionConfig")
            efficiency = config_field("dataEfficiencyConfig")
            dedup = field(efficiency, "dedupEnabled")
            compression = field(efficiency, "compressionEnabled")
            data_efficiency = "dedup_compression" if dedup is True else "compression" if compression is True else "none" if dedup is False or compression is False else None
            domains = field(target.configurationEx, "vsanConfigInfo.faultDomainConfig.faultDomains")
            if domains is None:
                # Fault domains are a per-host field in older OSA configs.
                names = {}
                for host in hosts:
                    domain = field(host.config, "vsanHostConfig.faultDomainInfo.name")
                    if domain:
                        names.setdefault(domain, []).append(identifier(host))
                domains = [{"name": name, "hosts": ids} for name, ids in names.items()]
            else:
                domains = [{"name": field(d, "name"), "hosts": plain(field(d, "hosts", []))} for d in domains]
            disk_groups = [g for host in hosts for g in s.get("host." + identifier(host) + ".disk_groups", [])]
            capacities = [d.get("ssd") for g in disk_groups for d in g.get("capacity", [])]
            all_flash = True if capacities and all(v is True for v in capacities) else False if capacities and all(v is False for v in capacities) else None
            auto = field(target.configurationEx, "vsanConfigInfo.defaultConfig.autoClaimStorage")
            return {"evc": field(target.summary, "currentEVCModeKey"), "auto_claim": auto if auto is not None else False,
                    "auto_claim_property_present": auto is not None, "fault_domains": domains, "encryption": field(encryption, "encryptionEnabled"),
                    "data_efficiency": data_efficiency, "all_flash": all_flash}
        self._capture(s, "cluster.settings", ["ClusterComputeResource.summary.currentEVCModeKey; configurationEx.vsanConfigInfo.defaultConfig.autoClaimStorage,faultDomainConfig; VsanConfigInfoEx.dataEncryptionConfig,dataEfficiencyConfig; HostVsanHostConfig.faultDomainInfo,storageInfo.diskMapping"], settings)
        health_native = self._capture(s, "cluster.cached_health_raw", ["VsanVcClusterHealthSystem.QueryClusterHealthSummary(fetchFromCache=True)"],
                                      lambda: plain(query(mos.get("vsan-cluster-health-system"), "QueryClusterHealthSummary", cluster=target, fetchFromCache=True)))
        if health_native is not None:
            derived = derived_health(health_native)
            for key, value in derived.items():
                s.put("cluster." + key, value, "缓存健康 QueryClusterHealthSummary(fetchFromCache=True): " + key)
        else:
            for key in ("health", "partition", "objects", "disks", "kms"):
                failed = s.reads["cluster.cached_health_raw"]
                s.failed("cluster." + key, failed.sources, failed.error, failed.explanation)
        self._capture(s, "cluster.resync", ["VsanObjectSystem.QuerySyncingVsanObjectsSummary"], lambda: resync(query(mos.get("vsan-cluster-object-system"), "QuerySyncingVsanObjectsSummary", cluster=target)))
        def capacity():
            result = query(mos.get("vsan-cluster-space-report-system"), "QuerySpaceUsage", cluster=target)
            total, free = field(result, "totalCapacityB"), field(result, "freeCapacityB")
            used = total - free if total is not None and free is not None else None
            return {"total_bytes": total, "free_bytes": free, "used_bytes": used, "used_percent": used / total * 100 if used is not None and total else None, "raw": plain(result)}
        self._capture(s, "cluster.capacity", ["VsanSpaceReportSystem.QuerySpaceUsage: totalCapacityB,freeCapacityB"], capacity)
        def ha():
            issues = []
            for obj in [target, *hosts]:
                for issue in obj.configIssue:
                    message = text(issue, "fullFormattedMessage") or str(plain(issue))
                    if any(v in (message + type(issue).__name__).lower() for v in ("ha", "das", "fdm", "availability")):
                        issues.append(f"{obj.name}：{message}")
            return {"issues": issues}
        self._capture(s, "cluster.ha", ["ClusterComputeResource/HostSystem.configIssue"], ha)
        def alarms():
            result = []
            for obj in [target, *hosts]:
                for alarm in obj.triggeredAlarmState:
                    result.append({"name": field(alarm, "alarm.info.name"), "object": field(alarm, "entity.name"), "status": str(field(alarm, "overallStatus")), "time": plain(field(alarm, "time"))})
            return result
        self._capture(s, "cluster.alarms", ["ClusterComputeResource/HostSystem.triggeredAlarmState; Alarm.info.name; ManagedEntity.name"], alarms)

    def _new_license(self, s):
        ownership = s.get("new.ownership", {})
        if ownership.get("owner") != "this":
            return
        entity_id = ownership.get("inventory_host_id")
        def assigned():
            if not entity_id:
                raise RuntimeError("缺少新主机 vCenter 实体标识，不能精确读取许可分配")
            manager = self._content.licenseManager.licenseAssignmentManager
            assignments = query(manager, "QueryAssignedLicenses", entityId=entity_id)
            matches = [a for a in assignments if field(a, "entityId") == entity_id and license_info(a.assignedLicense).get("product") == "esxi"]
            if not matches:
                return {"assigned": False, "id": "", "entity_id": entity_id}
            if len(matches) != 1:
                raise RuntimeError("新主机 ESXi 许可分配不唯一，不能确定当前分配")
            row = license_info(matches[0].assignedLicense, matches)
            stock = next((item for item in s.get("vc.licenses", []) if item.get("id") == row["id"]), {})
            return {**stock, **row, "assigned": True, "entity_id": entity_id}
        row = self._capture(s, "new.esxi_license", ["LicenseAssignmentManager.QueryAssignedLicenses(entityId=新主机) → entityId,assignedLicense"], assigned)
        if row and row.get("assigned") is True:
            s.put("new.ownership", {**ownership, "esxi_license_id": row["id"]},
                  *s.reads["new.ownership"].sources, "LicenseAssignmentManager.QueryAssignedLicenses(entityId=新主机).assignedLicense")

    def _licenses(self, s, target):
        def assignments_for(entity_id):
            manager = self._content.licenseManager.licenseAssignmentManager
            return query(manager, "QueryAssignedLicenses", entityId=entity_id)

        rows = self._capture(s, "vc.licenses", ["LicenseManager.licenses(name,editionKey,costUnit,total,used,properties); LicenseAssignmentManager.QueryAssignedLicenses"],
                             lambda: [license_info(l) for l in self._content.licenseManager.licenses])
        hosts = self._retry_read("现有节点许可清单", lambda: list(target.host))
        for host in hosts:
            def assigned_host():
                assignments = assignments_for(identifier(host))
                matches = [a for a in assignments if field(a, "entityId") == identifier(host) and license_info(a.assignedLicense).get("product") == "esxi"]
                if not matches:
                    return {}
                if len(matches) != 1:
                    raise RuntimeError("未取得唯一的现有节点 ESXi 许可分配")
                row = license_info(matches[0].assignedLicense, matches)
                stock = next((l for l in rows or [] if l["id"] == row["id"]), None)
                if stock:
                    stock["existing_host_ids"].append(identifier(host))
                    stock["in_use_by"].append(host.name)
                    row = {**row, **stock}
                return row
            self._capture(s, "host." + identifier(host) + ".esxi_license", ["LicenseAssignmentManager.QueryAssignedLicenses(entityId=host) → assignedLicense.name/editionKey/properties/costUnit/total/used"], assigned_host)
        if rows is not None:
            s.put("vc.licenses", rows, "LicenseManager.licenses; existing HostSystem LicenseAssignmentManager.QueryAssignedLicenses(entityId=host)")
        def current():
            assignments = assignments_for(identifier(target))
            candidates = [a for a in assignments if field(a, "entityId") == identifier(target)]
            vsan = [a for a in candidates if license_info(a.assignedLicense).get("product") == "vsan"]
            if len(vsan) != 1:
                raise RuntimeError("未取得唯一的目标集群 vSAN 许可分配")
            row = license_info(vsan[0].assignedLicense, vsan)
            stock = next((r for r in rows or [] if r["id"] == row["id"]), None)
            if stock:
                row = {**row, **stock, "assigned_entity_ids": [identifier(target)]}
            return row
        self._capture(s, "cluster.vsan_license", ["LicenseAssignmentManager.QueryAssignedLicenses(entityId=cluster) → assignedLicense; LicenseManager.licenses"], current)

    def _vlcm(self, cluster_id):
        address = endpoint(self.credentials.server)
        authorization = base64.b64encode((self.credentials.username + ":" + self.credentials.password).encode()).decode()
        session = None
        try:
            request = Request("https://" + address + "/api/session", method="POST", headers={"Authorization": "Basic " + authorization})
            with urlopen(request, context=create_ssl_context(), timeout=self.timeout) as response:
                session = json.load(response)
            if not isinstance(session, str):
                raise RuntimeError("REST 登录没有返回会话标识")
            self._secrets = (*self._secrets, session)
            url = "https://" + address + "/api/esx/settings/clusters/" + cluster_id + "/enablement/software"
            request = Request(url, method="GET", headers={"vmware-api-session-id": session})
            with urlopen(request, context=create_ssl_context(), timeout=self.timeout) as response:
                result = json.load(response)
            return {"enabled": result.get("enabled"), "raw": result} if isinstance(result, dict) else {"enabled": None}
        finally:
            if session:
                try:
                    request = Request("https://" + address + "/api/session", method="DELETE", headers={"vmware-api-session-id": session})
                    with urlopen(request, context=create_ssl_context(), timeout=self.timeout):
                        pass
                except Exception:
                    pass  # Session cleanup only; never log session credentials.

    @contextmanager
    def _pbm_context(self):
        from pyVmomi import VmomiSupport
        cookie = SimpleCookie()
        cookie.load(str(getattr(self._si._stub, "cookie", "") or ""))
        if "vmware_soap_session" not in cookie:
            raise RuntimeError("vCenter 会话没有 vmware_soap_session cookie，无法沿用 PBM 会话")
        token = cookie["vmware_soap_session"].value
        self._secrets = (*self._secrets, token)
        http_context = VmomiSupport.GetHttpContext()
        request_context = VmomiSupport.GetRequestContext()
        missing = object()
        previous_http = http_context.get("cookies", missing)
        previous_request = request_context.get("vcSessionCookie", missing)
        canonical = SimpleCookie()
        canonical["vmware_soap_session"] = token
        http_context["cookies"] = canonical
        request_context["vcSessionCookie"] = token
        try:
            yield token
        finally:
            if previous_http is missing:
                http_context.pop("cookies", None)
            else:
                http_context["cookies"] = previous_http
            if previous_request is missing:
                request_context.pop("vcSessionCookie", None)
            else:
                request_context["vcSessionCookie"] = previous_request

    def _policies(self, target):
        from pyVmomi import SoapStubAdapter, pbm
        native_vms = list(target.resourcePool.vm)
        def children(pool):
            result = list(pool.vm)
            for child in pool.resourcePool:
                result.extend(children(child))
            return result
        native_vms = children(target.resourcePool)
        ids = {identifier(vm): vm.name for vm in native_vms}
        if not ids:
            return {"scope": "缓存 VM rollup（无虚拟机）", "items": [], "coverage": "empty-inventory"}
        with self._pbm_context() as token:
            stub = SoapStubAdapter(host=endpoint(self.credentials.server), port=443, path="/pbm/sdk", version=pbm.compliance.ComplianceManager._GetMethodInfo("QueryByRollupComplianceStatus").version,
                                   sslContext=create_ssl_context(), httpConnectionTimeout=self.timeout)
            stub.cookie = 'vmware_soap_session="' + token + '"'
            try:
                manager = query(pbm.ServiceInstance("ServiceInstance", stub), "RetrieveContent").complianceManager
                observed = {}
                for status in ("compliant", "nonCompliant", "outOfDate", "notApplicable", "unknown"):
                    self._stop()
                    refs = query(manager, "QueryByRollupComplianceStatus", status=status)
                    for ref in refs:
                        if ref.key in ids:
                            observed.setdefault(ref.key, []).append(status)
                return {"scope": "缓存 VM rollup（不是逐虚拟磁盘检查）", "coverage": "vm-rollup-only",
                        "items": [{"vm": name, "entity": key, "status": observed[key][0] if len(observed.get(key, [])) == 1 else "unknown"} for key, name in ids.items()]}
            finally:
                stub.DropConnections()

    def _ownership(self, new, target):
        from pyVmomi import vim
        management = field(new.summary, "managementServerIp")
        uuid = field(new.hardware, "systemInfo.uuid")
        matches = [o for o in self._inventory if isinstance(o, vim.HostSystem) and uuid and field(o.hardware, "systemInfo.uuid") == uuid]
        if matches:
            host = matches[0]
            parent = host.parent
            same_cluster = identifier(parent) == identifier(target)
            cluster_vm_count = sum(len(h.vm) for h in parent.host) if isinstance(parent, vim.ClusterComputeResource) else len(host.vm)
            return {"owner": "this", "location": "target_cluster" if same_cluster else "other_cluster" if isinstance(parent, vim.ClusterComputeResource) and cluster_vm_count else "empty_cluster" if isinstance(parent, vim.ClusterComputeResource) else "standalone",
                    "management_server_ip": management, "inventory_host_id": identifier(host), "cluster_id": identifier(parent) if isinstance(parent, vim.ClusterComputeResource) else "", "cluster_vm_count": cluster_vm_count}
        if not management:
            return {"owner": "none", "location": "standalone", "management_server_ip": "", "inventory_host_id": "", "cluster_vm_count": len(new.vm)}
        vc_ips = {row[4][0] for row in socket.getaddrinfo(endpoint(self.credentials.server), None)}
        return {"owner": "unknown" if management in vc_ips else "other", "location": "unknown", "management_server_ip": management, "inventory_host_id": "", "cluster_vm_count": len(new.vm)}

    @staticmethod
    def _evc(new, target, modes):
        key = field(target.summary, "currentEVCModeKey")
        mode = next((m for m in modes if field(m, "key") == key), None)
        capabilities = {text(c, "key"): str(field(c, "value")) for c in field(new.config, "featureCapability", [])}
        requirements = {text(c, "key"): str(field(c, "value")) for c in field(mode, "featureCapability", [])}
        result = None
        if mode is not None and requirements and all(k in capabilities for k in requirements):
            # Only compare explicit Boolean/numeric feature requirements. CPUID
            # masks/featureRequirement expressions need a separate interpreter.
            numeric = all(re.fullmatch(r"\d+", v) and re.fullmatch(r"\d+", capabilities[k]) for k, v in requirements.items())
            if numeric and not field(mode, "featureMask") and not field(mode, "featureRequirement"):
                result = all(int(capabilities[k]) >= int(v) for k, v in requirements.items())
        packages = field(new.hardware, "cpuPkg", [])
        if mode is not None and packages and cpu_vendor(field(packages[0], "vendor")) != cpu_vendor(field(mode, "vendor")):
            result = False
        return {"evc_mode": key, "evc_compatible": result, "features": capabilities, "required_features": requirements,
                "max_evc_mode": field(new.summary, "maxEVCModeKey"), "comparison": "显式 featureCapability 数字要求；掩码或表达式未解析时返回未能检查"}

    def final_pings(self, snapshot: Snapshot, plan: dict, new_password: str) -> list[dict]:
        """Read-only W-09 check from actual new-host vmks to every old node."""
        from ..planning.planner import planned_vmks, service_roles
        self._secrets = (self.credentials.password, new_password)
        source_address = snapshot.origin.get("new_host", "")
        source_name = snapshot.get("new.identity", {}).get("name", "")
        source_id = snapshot.get("new.connection", {}).get("host_id", "")
        rows = []
        for key, planned in planned_vmks(plan):
            wanted = set(service_roles(planned, key)) & {"vmotion", "vsan"}
            source = next((vmk for vmk in snapshot.get("new.network", {}).get("vmks", []) if vmk.get("ip") == planned.get("ip") and wanted and wanted <= set(service_roles(vmk))), None)
            for host_id in snapshot.get("cluster.host_ids", []):
                if host_id == snapshot.get("new.ownership", {}).get("inventory_host_id"):
                    continue
                self._stop()
                host_name = snapshot.get(f"host.{host_id}.identity", {}).get("name") or "未能读取主机名"
                target = next((vmk for vmk in snapshot.get(f"host.{host_id}.network", {}).get("vmks", []) if wanted and wanted <= set(service_roles(vmk))), None)
                mtu = planned.get("mtu")
                row = {"plan_key": key, "roles": sorted(wanted), "source_host": source_name, "source_vmk": source.get("device") if source else None,
                       "target_host": host_name, "target_host_id": host_id, "target_ip": target.get("ip") if target else None,
                       "mtu": mtu, "payload": mtu - 28 if isinstance(mtu, int) else None, "packets": 3,
                       "large_ping": None, "small_ping": None, "at": now(), "errors": [], "raw": {},
                       "source": "新主机 Get-EsxCli -V2 → network.diag.ping；DF=True，负载=MTU-28，count=3"}
                if not source or not target or not source_address or not source_name or not isinstance(mtu, int) or not 576 <= mtu <= 9000 or source.get("mtu") != mtu:
                    row["errors"].append("新主机实际 vmk、目标 vmk 或 MTU 与规划无法匹配，未发送探测")
                    rows.append(row)
                    continue
                try:
                    if ipaddress.ip_address(target.get("ip", "")).version != 4:
                        raise ValueError("目标不是 IPv4")
                except ValueError:
                    row["errors"].append("目标 vmk IPv4 地址未能核实，未发送探测")
                    rows.append(row)
                    continue
                try:
                    raw = self.powercli.run(source_address, "root", new_password, source_id, source_name, "ping_large", ip=target["ip"], vmk=source["device"], size=mtu - 28)
                    row["raw"]["large"] = clean(raw, self._secrets)
                    received = received_packets(raw)
                    row["large_received"] = received
                    row["large_ping"] = received == 3 if received is not None else None
                except Exception as exc:
                    row["errors"].append(clean(f"大包 {type(exc).__name__}: {exc}", self._secrets))
                if row["large_ping"] is not True:
                    self._stop()
                    try:
                        raw = self.powercli.run(source_address, "root", new_password, source_id, source_name, "ping", ip=target["ip"], vmk=source["device"])
                        row["raw"]["small"] = clean(raw, self._secrets)
                        row["small_ping"] = ping_reply(raw)
                    except Exception as exc:
                        row["errors"].append(clean(f"小包 {type(exc).__name__}: {exc}", self._secrets))
                rows.append(row)
        return rows or [{"source_host": source_name, "source_vmk": None, "target_host": "未能读取目标节点", "target_ip": None,
                         "large_ping": None, "small_ping": None, "errors": ["没有可验证的 vSAN／vMotion vmk 目标，不能视为探测通过"], "raw": {}, "at": now()}]

    def probe(self, snapshot: Snapshot, role: str, ip: str) -> dict:
        address = ipaddress.ip_address(ip)
        if address.version != 4 or role not in ("vsan", "vmotion", "shared"):
            raise ValueError("只允许探测规划的 vSAN／vMotion IPv4")
        required_roles = {"vsan", "vmotion"} if role == "shared" else {role}
        selected = None
        for host_id in snapshot.get("cluster.host_ids", []):
            for vmk in snapshot.get("host." + host_id + ".network", {}).get("vmks", []):
                try:
                    same_network = address in ipaddress.ip_network(f"{vmk['ip']}/{vmk['mask']}", strict=False)
                except (KeyError, ValueError):
                    continue
                if required_roles.issubset(set(vmk.get("roles", []))) and same_network:
                    selected = (host_id, snapshot.get("host." + host_id + ".identity", {}).get("name", ""), vmk["device"])
                    break
            if selected:
                break
        if selected is None:
            raise ValueError("现有节点中找不到同一网段、同一角色的 vmk，不能提供探测")
        host_id, name, vmk = selected
        self._stop()
        data = self.powercli.run(self.credentials.server, self.credentials.username, self.credentials.password, host_id, name, "ping", ip=ip, vmk=vmk)
        reply = ping_reply(data)
        return {"ip": ip, "role": role, "roles": sorted(required_roles), "reply": reply, "source_host": name, "source_vmk": vmk, "packets": 3, "at": now(),
                "message": "已有设备在用这个地址，请换一个" if reply is True else "未发现占用；没有回应不代表一定无人使用" if reply is False else "未能探测：返回值不能确认回应情况",
                "raw": clean(data, self._secrets), "source": "PowerCLI Get-EsxCli -V2 → network.diag.ping.Invoke(count=3)"}
