"""Real SDK proxy/spec classes over an entirely in-memory SOAP stub."""
from copy import deepcopy
from types import SimpleNamespace as NS
from datetime import UTC, datetime

import pytest
from pyVmomi import vim

from vstacklens.vsan_expansion.checks import cluster_checks, host_checks
from vstacklens.vsan_expansion.executor.engine import SimulationEngine
from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
from vstacklens.vsan_expansion.executor.operations import Operation, OperationError, WHITELIST
from vstacklens.vsan_expansion.executor.simulation import SimulatedEnvironment
from vstacklens.vsan_expansion.fixtures import load_scene, example_plan
from vstacklens.vsan_expansion.model import Snapshot, now
from vstacklens.vsan_expansion.planning import manual_steps, network_template, validate_plan
from vstacklens.vsan_expansion.planning.preparation import manual_fingerprint
from vstacklens.vsan_expansion.readers.live import Credentials
from vstacklens.vsan_expansion.readers.normalize import license_info


class Clock:
    def __init__(self): self.value = 0
    def __call__(self): return self.value
    def sleep(self, seconds): self.value += seconds


class FakeWorld:
    def __init__(self, scene="standard"):
        self.source = load_scene(scene)
        self.source.origin["mode"] = "live"
        self.plan = example_plan(self.source)
        fp = ":".join(["AB"] * 20)
        self.plan.update(certificate_thumbprint=fp, certificate_evidence={"sha1": fp, "address": self.plan["new_host"], "read_at": now()})
        self.model = SimulatedEnvironment(self.source, self.plan)
        self.clock = Clock()
        self.pending = None
        self.calls = []
        self.tasks = {}
        self.delay = 0
        self.readbacks = 0
        self.task_running = False
        self.task_fault = None
        self.expired = False
        self.no_transition = False
        self.raise_after_health = False
        self.license_fault = False
        self.fresh_managers = False
        self.existing_hosts = []
        self.after_write = False
        self.prior = None
        self._stub = self
        self.version = "vim.version.version12"
        self.host = vim.HostSystem("host-live-new", self)
        self.model.new_id = self.host._moId
        self.direct = vim.HostSystem("ha-host", self)
        self.compute = vim.ComputeResource("compute-new", self)
        self.cluster = vim.ClusterComputeResource(self.plan["target"]["id"], self)
        self.folder = vim.Folder("folder-hosts", self)
        self.si = vim.ServiceInstance("ServiceInstance", self)
        self.managers = NS(networkSystem=vim.host.NetworkSystem("network-new", self), dateTimeSystem=vim.host.DateTimeSystem("time-new", self),
                           serviceSystem=vim.host.ServiceSystem("service-new", self), virtualNicManager=vim.host.VirtualNicManager("vnic-new", self))
        self.license_manager = vim.LicenseAssignmentManager("license-manager", self)
        self.vsan = {"vsan-cluster-config-system": vim.cluster.VsanVcClusterConfigSystem("vsan-config", self),
                     "vsan-disk-management-system": vim.cluster.VsanVcDiskManagementSystem("vsan-disks", self),
                     "vsan-cluster-health-system": vim.cluster.VsanVcClusterHealthSystem("vsan-health", self)}
        self.dvs = {}
        self.pgs = []
        for sw in self.plan["network"]["switches"]:
            if sw["type"] != "vds": continue
            obj = vim.DistributedVirtualSwitch(sw["id"], self)
            self.dvs[sw["id"]] = obj
            self.source.put("dvs." + sw["id"] + ".uplink_ports", [{"name": u["name"], "key": "port-" + u["name"]} for u in sw["uplinks"]], "Fake read")
            self.model.snapshot.put("dvs." + sw["id"] + ".uplink_ports", self.source.get("dvs." + sw["id"] + ".uplink_ports"), "Fake read")
            for i, pg in enumerate(sw["portgroups"]):
                obj_pg = vim.dvs.DistributedVirtualPortgroup(f"pg-{i}", self)
                self.pgs.append(obj_pg)
        self.content = NS(about=NS(instanceUuid=self.source.get("vc.about")["instance_uuid"]), licenseManager=NS(licenseAssignmentManager=self.license_manager, licenses=[]))
        license_native = vim.LicenseManager.LicenseInfo(licenseKey="LICENCE-SECRET", name="vSphere Enterprise Plus", editionKey="esx.enterprisePlus")
        license_id = license_info(license_native)["id"]
        self.plan["license_id"] = self.model.plan["license_id"] = license_id
        self.source.get("vc.licenses")[0]["id"] = license_id
        self.model.snapshot.get("vc.licenses")[0]["id"] = license_id
        self.source.get("new.ownership")["esxi_license_id"] = license_id
        self.model.snapshot.get("new.ownership")["esxi_license_id"] = license_id
        for host_id in self.source.get("cluster.host_ids"):
            self.source.get(f"host.{host_id}.esxi_license")["id"] = license_id
            self.model.snapshot.get(f"host.{host_id}.esxi_license")["id"] = license_id
        self.content.licenseManager.licenses = [license_native]
        self.handles = {"si": self.si, "content": self.content, "host": self.host, "esxi_host": self.direct, "folder": self.folder,
                        "cluster": self.cluster, "license": self.license_manager, "dvs": self.dvs, "pgs": self.pgs, "vsan": self.vsan,
                        "certificate": self.plan["certificate_evidence"]}
        self.registry = [{"address": self.source.origin["vcenter"], "instance_uuid": self.source.get("vc.about")["instance_uuid"]}]
        self.backend = LiveBackend(Credentials(self.source.origin["vcenter"], "engineer", "VC-SECRET"), self.source, self.plan,
                                  self.registry, new_password="ESXI-SECRET", handles=self.handles, refresh=self.refresh,
                                  reader=NS(final_pings=self.pings),
                                  clock=self.clock, sleep=self.clock.sleep, timeouts={"other": 3, "move_host": 3, "disk_group": 3, "maintenance": 3, "dvs": 3, "add_host": 3, "readback": 6}, poll_interval=1)
        original = self.backend._invoke
        def dispatch(op, native, alias, kwargs):
            self.pending = op
            return original(op, native, alias, kwargs)
        self.backend._invoke = dispatch

    def pings(self, snapshot, plan, password):
        return [{"plan_key":key,"source_vmk":next(v["device"] for v in snapshot.get("new.network")["vmks"] if v.get("ip")==row["ip"]),"target_host_id":host,
                 "target_host":host,"target_ip":next(v["ip"] for v in self.source.get(f"host.{host}.network")["vmks"] if set(v["roles"]) & set(row["roles"])),
                 "mtu":row["mtu"],"payload":row["mtu"]-28,"packets":3,"large_ping":True,"small_ping":None,"errors":[]} for key,row in plan["network"]["vmks"].items() for host in self.source.get("cluster.host_ids")]

    def refresh(self, step, snapshot):
        if self.after_write:
            self.readbacks += 1
            if self.readbacks <= self.delay:
                result=Snapshot.from_dict(self.prior.to_dict());result.origin["mode"]="live";return result
        result=self.model.read();result.origin["mode"]="live";return result

    def native_health(self):
        health = self.model.snapshot.get("cluster.health")
        tests = [NS(testId=t["id"], testName=t["name"], testHealth=t["status"], testDetails=[]) for t in health["tests"]]
        return NS(timestamp=now(), overallHealth="green", groups=[NS(groupTests=tests)],
                  objectHealth=NS(objectHealthDetail=[NS(health="healthy", numObjects=320)]),
                  physicalDisksHealth=[NS(hostname="new-host", disks=[NS(name="disk", summaryHealth="green", operationalHealth="ok")])])

    def InvokeAccessor(self, obj, prop):
        name, key = prop.name, obj._moId
        s = self.model.snapshot
        if key.startswith("task-"):
            return self.tasks[key]
        if obj in (self.host, self.direct):
            if name == "hardware": return NS(systemInfo=NS(uuid=self.source.get("new.identity")["uuid"]))
            if name == "configManager":
                if self.fresh_managers:
                    return NS(**{key:type(value)(value._moId,self) for key,value in vars(self.managers).items()})
                return self.managers
            if name == "name": return s.get("new.identity")["name"]
            if name == "vm": return []
            if name == "runtime": return NS(inMaintenanceMode=s.get("new.runtime")["maintenance"])
            if name == "parent": return self.cluster if s.get("new.ownership")["location"] == "target_cluster" else self.compute
            if name == "config":
                disks = [vim.host.ScsiDisk(canonicalName=d["id"], ssd=d["ssd"], model=d["model"], capacity=vim.host.DiskDimensions.Lba(blockSize=512, block=d["size_bytes"]//512)) for d in s.get("new.disks")]
                return NS(storageDevice=NS(scsiLun=disks))
        if obj == self.cluster:
            if name == "name": return self.plan["target"]["name"]
            if name == "host": return [*self.existing_hosts,self.host]
        if obj == self.compute and name == "name": return "esxi04 independent"
        if obj == self.compute and name == "host": return [self.host]
        for sw in self.plan["network"]["switches"]:
            if sw["type"] == "vds" and obj == self.dvs[sw["id"]]:
                if name == "name": return sw["name"]
                if name == "uuid": return "uuid-" + sw["id"]
                if name == "config": return NS(configVersion="42", host=[],uplinkPortgroup=[NS(key="uplink-pg")],uplinkPortPolicy=NS(uplinkPortName=[u["name"] for u in sw["uplinks"]]))
        if obj in self.pgs:
            index = self.pgs.index(obj)
            sw = next(v for v in self.plan["network"]["switches"] if v["type"] == "vds")
            if name == "name": return sw["portgroups"][index]["name"]
            if name == "key": return obj._moId
            if name == "config": return NS(distributedVirtualSwitch=self.dvs[sw["id"]])
        raise AttributeError((obj._moId, name))

    def InvokeMethod(self, obj, method, args, outerStub=None):
        if self.expired:
            raise vim.fault.NotAuthenticated(msg="session expired VC-SECRET")
        if obj==self.si and method.wsdlName=="CurrentTime":
            return datetime.now(UTC)
        if self.license_fault and method.wsdlName=="UpdateAssignedLicense":
            raise vim.fault.InvalidLicense(msg="rejected actual key LICENCE-SECRET")
        kwargs = dict(zip((p.name for p in method.params), args))
        self.calls.append({"object": obj, "method": method.wsdlName, "kwargs": kwargs})
        op = self.pending
        assert op and method.wsdlName == op.method.rsplit(".",1)[-1]
        self.prior = self.model.read()
        self.readbacks = 0
        self.after_write = True
        if op.direction == "undo":
            self.undo_transition(op)
        elif not self.no_transition:
            self.model._transition(op)
            self.model._sync_inventory()
        if op.method.endswith("VsanQueryVcClusterHealthSummary"):
            if self.raise_after_health:
                raise OSError("connection lost after remote health work")
            return self.native_health()
        if method.result is vim.Task:
            key = f"task-{len(self.calls)}"
            wrapped = NS(fault=self.task_fault, localizedMessage="SDK disk failure 原文") if self.task_fault else None
            self.tasks[key] = NS(state="error" if self.task_fault else "running" if self.task_running else "success", error=wrapped)
            return vim.Task(key, self)
        if op.method.endswith("AddVirtualNic"):
            return self.model.snapshot.get("new.network")["vmks"][-1]["device"]
        return None

    def undo_transition(self, op):
        s, p, name = self.model.snapshot, op.parameters, op.method
        network = s.get("new.network")
        if name.endswith("RemoveVirtualNic"):
            network["vmks"][:] = [v for v in network["vmks"] if v["device"] != p["device"]]
        elif name.endswith("RemovePortGroup"):
            for sw in network["switches"]:
                sw["portgroups"][:] = [v for v in sw["portgroups"] if v["name"] != p["name"]]
        elif name.endswith("RemoveVirtualSwitch"):
            network["switches"][:] = [v for v in network["switches"] if v["name"] != p["name"]]
            for nic in network["pnics"]:
                if nic.get("switch")==p["name"]:nic["switch"]=""
        elif name.endswith("ReconfigureDvs_Task"):
            removed = {v.get("name") for v in network["switches"] if v.get("id") == op.target["id"]}
            network["switches"][:] = [v for v in network["switches"] if v.get("id") != op.target["id"]]
            for nic in network["pnics"]:
                if nic.get("switch") in removed: nic["switch"] = ""
        elif name.endswith("StopService"):
            s.get("new.base")["ntpd_running"] = False
        elif name.endswith("UpdateServicePolicy"):
            s.get("new.base")["ntpd_policy"] = p["policy"]
        elif name.endswith("Destroy_Task"):
            s.get("new.ownership").update(owner="none", inventory_host_id="", location="standalone")
        else:
            self.model._transition(op)

    def op(self, method, step, params=None, direction="execute", resource=None):
        kind = method.split(".")[0]
        obj = resource or self.backend.scope
        if kind == "Folder": obj = self.plan["target"]["datacenter_id"] + "/hostFolder"
        if kind.startswith("Cluster") or kind.startswith("VsanVc"): obj = self.plan["target"]["id"]
        return Operation(step,method,{"type":kind,"id":obj,"host":self.backend.scope},params or {},"fake child step",direction)

    def engine(self, stop_after=None):
        s=self.source
        findings=cluster_checks(s)+host_checks(s,network_template(s))+validate_plan(s,self.plan)
        confirmations={f.code:{"fingerprint":f.fingerprint,"operator":"FakeSDK"} for f in findings if f.grade=="confirm"}
        manuals={m["id"]:{"status":"manual","confirmation_party":"工程师","operator":"FakeSDK","at":now(),"note":"FakeSDK explicit attestation","fingerprint":manual_fingerprint(s,m,findings)} for m in manual_steps(s,self.plan,findings) if m["stage"]=="before"}
        engine=SimulationEngine(s,self.plan,confirmations=confirmations,manual_states=manuals,backend=self.backend,allowed_vcenters=self.registry)
        engine.stop_after=stop_after
        return engine


def test_native_sdk_metadata_aliases_match_approved_methods():
    from vstacklens.vsan_expansion.executor.live_backend import SDK_ALIAS
    classes = {"HostDateTimeSystem":vim.host.DateTimeSystem,"HostServiceSystem":vim.host.ServiceSystem,"HostVirtualNicManager":vim.host.VirtualNicManager,
               "DistributedVirtualSwitch":vim.DistributedVirtualSwitch,"Folder":vim.Folder,"HostSystem":vim.HostSystem,"ClusterComputeResource":vim.ClusterComputeResource,
               "VsanVcClusterConfigSystem":vim.cluster.VsanVcClusterConfigSystem,"VsanVcClusterHealthSystem":vim.cluster.VsanVcClusterHealthSystem,"ComputeResource":vim.ComputeResource}
    for name, alias in SDK_ALIAS.items():
        kind, wsdl = name.split(".")
        assert classes[kind]._GetMethodInfo(alias).wsdlName == wsdl


def test_real_dns_spec_and_logs_never_persist_credentials():
    w=FakeWorld()
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    values={k:w.plan["base"].get(k) for k in ("hostname","domain","dns_servers","search_domains")}
    op=w.op("HostNetworkSystem.UpdateDnsConfig",4,{"base":values})
    w.backend.apply(op)
    assert isinstance(w.calls[0]["kwargs"]["config"],vim.host.DnsConfig)
    assert w.calls[0]["object"] == w.managers.networkSystem
    assert "VC-SECRET" not in str(w.backend.log) and "ESXI-SECRET" not in str(w.backend.log)


def test_vds_spec_contains_only_new_host_and_selected_nonmanagement_uplinks():
    w=FakeWorld("vds")
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    sw=deepcopy(w.plan["network"]["switches"][0])
    sw["uplinks"]=[{"name":u["name"],"nic":u["selected_nic"],"role":u["role"]} for u in w.plan["network"]["uplinks"]]
    op=w.op("DistributedVirtualSwitch.ReconfigureDvs_Task",7,{"switch":sw},resource=sw["id"])
    w.backend.apply(op)
    spec=w.calls[0]["kwargs"]["spec"]
    assert spec.configVersion=="42" and len(spec.host)==1
    assert spec.host[0].host == w.host and spec.host[0].operation=="add"
    assert {p.pnicDevice for p in spec.host[0].backing.pnicSpec}=={"vmnic2","vmnic3"}
    assert "vmnic0" not in {p.pnicDevice for p in spec.host[0].backing.pnicSpec}
    assert all(p.uplinkPortKey is None and p.uplinkPortgroupKey=="uplink-pg" for p in spec.host[0].backing.pnicSpec)


def test_gate_rejects_native_object_and_assembled_spec_tampering_before_sdk():
    w=FakeWorld("vds")
    sw=deepcopy(w.plan["network"]["switches"][0]);sw["uplinks"]=[{"name":u["name"],"nic":u["selected_nic"],"role":u["role"]} for u in w.plan["network"]["uplinks"]]
    op=w.op("DistributedVirtualSwitch.ReconfigureDvs_Task",7,{"switch":sw},resource=sw["id"])
    native,alias,kwargs=w.backend._prepare(op)
    kwargs["spec"].host.append(vim.dvs.HostMember.ConfigSpec(operation="add",host=vim.HostSystem("existing-host",w)))
    with pytest.raises(OperationError): w.backend._invoke(op,native,alias,kwargs)
    native,alias,kwargs=w.backend._prepare(op)
    with pytest.raises(OperationError): w.backend._invoke(op,vim.DistributedVirtualSwitch("other",w),alias,kwargs)
    assert not w.calls


@pytest.mark.parametrize("case",["method","host","undo","uuid","insurance"])
def test_gate_and_execution_insurance_reject_before_sdk(case):
    w=FakeWorld();op=w.op("HostSystem.EnterMaintenanceMode_Task",3)
    if case=="method":op.method="HostNetworkSystem.UnapprovedMethod"
    if case=="host":op.target["host"]="existing-host"
    if case=="undo":op.direction="undo"
    if case=="uuid":w.content.about.instanceUuid="different-server"
    if case=="insurance":w.backend.registry=[]
    with pytest.raises((OperationError,PermissionError)):w.backend.apply(op)
    assert not w.calls


def test_task_timeout_but_readback_success_is_completed_without_duplicate():
    w=FakeWorld();w.task_running=True
    w.model.snapshot.get("new.runtime")["maintenance"]=True
    op=w.op("ClusterComputeResource.MoveInto_Task",11)
    result=w.backend.apply(op)
    assert result["timeout_readback_success"] and len(w.calls)==1
    assert w.backend.read().get("new.ownership")["location"]=="target_cluster"


def test_readback_delayed_twice_is_verified_on_third_real_refresh():
    w=FakeWorld();w.delay=2
    result=w.backend.apply(w.op("HostSystem.EnterMaintenanceMode_Task",3))
    assert result["readback_attempts"]==3
    assert w.backend.log[-1]["readback_attempts"]==3


def test_session_expired_stops_and_only_explicit_reconnect_permits_retry():
    w=FakeWorld();w.expired=True
    op=w.op("HostSystem.EnterMaintenanceMode_Task",3)
    with pytest.raises(OperationError,match="NotAuthenticated"):w.backend.apply(op)
    with pytest.raises(OperationError,match="LiveSessionStopped"):w.backend.apply(op)
    assert not w.calls
    w.expired=False;w.backend.reconnect();w.backend.apply(op)
    assert len(w.calls)==1 and "VC-SECRET" not in str(w.backend.log)


@pytest.mark.parametrize("scene",["standard","vds","shared-vmk"])
def test_fake_sdk_full_native_flow_uses_only_approved_methods_and_new_objects(scene):
    w=FakeWorld(scene); engine=w.engine()
    report=engine.run()
    assert engine.status=="waiting_exit",report["error"]
    assert not any(row["method"].endswith("ExitMaintenanceMode_Task") for row in w.backend.log)
    engine.exit_maintenance(confirm=True)
    assert engine.status=="completed",engine.report()["error"]
    assert w.backend.health_retests==1
    assert all(row["method"] in WHITELIST for row in w.backend.log)
    assert all(row["target"]["host"]==w.backend.scope for row in w.backend.log)
    assert "LICENCE-SECRET" not in str(w.backend.log)


def test_fake_sdk_task_fault_preserves_native_fault_type_and_localized_message():
    w=FakeWorld();engine=w.engine(stop_after=11);engine.run()
    assert engine.status=="paused"
    w.task_fault=vim.fault.InvalidState(msg="cache disk failed")
    engine.resume()
    assert engine.status=="failed" and engine.current_step==12
    assert "InvalidState" in engine.error["raw"] and "SDK disk failure 原文" in engine.error["raw"]
    assert engine.report()["host_state"]["in_cluster"]


def test_fake_sdk_undo_before_join_calls_only_created_objects_in_reverse_order():
    w=FakeWorld();engine=w.engine(stop_after=8);engine.run()
    assert engine.status=="paused",engine.report()["error"]
    report=engine.rollback(confirm=True)
    assert engine.status=="rolled_back",report["error"]
    undo=[row for row in w.backend.log if row["direction"]=="undo"]
    assert undo and undo[0]["method"].endswith("RemoveVirtualNic")
    assert any(row["method"]=="ComputeResource.Destroy_Task" for row in undo)
    assert undo[-1]["method"]=="HostSystem.ExitMaintenanceMode_Task"
    assert not w.backend.read().get("new.runtime")["maintenance"]


def test_fake_sdk_already_registered_host_is_never_destroyed_by_undo():
    w=FakeWorld();w.source.get("new.ownership").update(owner="this",location="standalone",inventory_host_id="host-live-new")
    w.model.snapshot.get("new.ownership").update(owner="this",location="standalone",inventory_host_id="host-live-new")
    w.backend._snapshot=w.source;w.backend.initial=Snapshot.from_dict(w.source.to_dict())
    engine=w.engine(stop_after=8);engine.run();engine.rollback(confirm=True)
    assert engine.status=="rolled_back"
    assert not any(row["method"]=="ComputeResource.Destroy_Task" for row in w.backend.log)


def test_fake_sdk_undo_conflict_stops_without_writing_and_provenance_roundtrips():
    w=FakeWorld();engine=w.engine(stop_after=8);engine.run()
    state=w.backend.export_state()
    assert state["created"]["vmks"] and state["created"]["registered"]
    assert "SECRET" not in str(state)
    w.backend.restore_state(state)
    count=len(w.calls)
    w.model.snapshot.get("new.network")["vmks"][-1]["mtu"]=1200
    with pytest.raises(OperationError,match="LiveUndoConflict") as failure:
        w.backend.undo_step(engine._baselines[8],Snapshot.from_dict(engine.steps[7]["after"]),8,"FakeSDK")
    assert any(row["path"].endswith(".mtu") and row["current"] == 1200 for row in failure.value.differences)
    assert len(w.calls)==count


def test_native_license_assignment_uses_only_new_host_entity_and_never_logs_key():
    w=FakeWorld();w.model.snapshot.get("new.ownership").pop("esxi_license_id")
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    w.backend.apply(w.op("LicenseAssignmentManager.UpdateAssignedLicense",6,{"license_id":w.plan["license_id"]}))
    kwargs=w.calls[-1]["kwargs"]
    assert kwargs["entity"]==w.host._moId and kwargs["licenseKey"]=="LICENCE-SECRET"
    assert "LICENCE-SECRET" not in str(w.backend.log)


def test_pending_native_task_is_not_dispatched_twice_after_timeout():
    w=FakeWorld();w.model.snapshot.get("new.runtime")["maintenance"]=True
    w.task_running=True;w.no_transition=True
    op=w.op("ClusterComputeResource.MoveInto_Task",11)
    with pytest.raises(OperationError,match="LiveReadbackMismatch"):w.backend.apply(op)
    state=w.backend.export_state()
    assert state["pending_tasks"][0]["status"]=="running"
    assert state["pending_tasks"][0]["task_id"]
    w.backend.restore_state(state)
    with pytest.raises(OperationError,match="LiveTaskStillRunning"):w.backend.apply(op)
    assert len(w.calls)==1


def test_uncertain_health_response_never_triggers_a_second_fresh_retest():
    w=FakeWorld();w.raise_after_health=True
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    op=w.op("VsanVcClusterHealthSystem.VsanQueryVcClusterHealthSummary",13,{"fetchFromCache":False})
    with pytest.raises(OperationError):w.backend.apply(op)
    assert w.backend.health_retests==1 and not w.backend.health_retest_verified
    state=w.backend.export_state();w.backend.restore_state(state)
    w.backend.reconnect()
    assert w.backend.health_retest_verified  # cache generation proves remote work
    with pytest.raises(OperationError):w.backend.apply(op)
    assert sum(call["method"]=="VsanQueryVcClusterHealthSummary" for call in w.calls)==1


def test_fd_spec_preserves_every_existing_member_and_only_places_new_host():
    w=FakeWorld();p1=vim.HostSystem("old-1",w);p2=vim.HostSystem("old-2",w)
    w.existing_hosts=[p1,p2]
    fds=[{"name":"rack-A","hosts":["old-1"]},{"name":"rack-B","hosts":["old-2"]}]
    w.backend.handles["fault_domains"]=deepcopy(fds)
    w.model.snapshot.get("cluster.settings")["fault_domains"]=deepcopy(fds)
    w.model.snapshot.get("new.ownership")["location"]="target_cluster"
    w.model.snapshot.get("new.runtime")["maintenance"]=True
    w.plan["fault_domain"]=w.backend.plan["fault_domain"]=w.model.plan["fault_domain"]="rack-B"
    w.backend.apply(w.op("VsanVcClusterConfigSystem.VsanClusterReconfig",11,{"fault_domain":"rack-B"}))
    spec=w.calls[-1]["kwargs"]["vsanReconfigSpec"]
    actual={fd.name:[h._moId for h in fd.hosts] for fd in spec.faultDomainsSpec.faultDomains}
    assert actual=={"rack-A":["old-1"],"rack-B":["old-2","host-live-new"]}
    assert spec.vsanClusterConfig is None and spec.dataEfficiencyConfig is None and spec.dataEncryptionConfig is None


def test_vds_spec_cannot_smuggle_management_nic_or_stale_config_version():
    w=FakeWorld("vds")
    sw=deepcopy(w.plan["network"]["switches"][0]);sw["uplinks"]=[{"name":u["name"],"nic":u["selected_nic"],"role":u["role"]} for u in w.plan["network"]["uplinks"]]
    op=w.op("DistributedVirtualSwitch.ReconfigureDvs_Task",7,{"switch":sw},resource=sw["id"])
    for mutation in (lambda s:setattr(s,"configVersion","stale"),lambda s:setattr(s.host[0].backing.pnicSpec[0],"pnicDevice","vmnic0")):
        native,alias,kwargs=w.backend._prepare(op);mutation(kwargs["spec"])
        with pytest.raises(OperationError):w.backend._invoke(op,native,alias,kwargs)
    assert not w.calls


def test_undo_original_or_management_vmk_has_no_sdk_exit():
    w=FakeWorld();before=w.source;after=w.backend.read()
    after.get("new.network")["vmks"].append({**deepcopy(after.get("new.network")["vmks"][0]),"device":"vmk99"})
    w.model.snapshot=Snapshot.from_dict(after.to_dict())
    with pytest.raises(OperationError):w.backend.undo_step(before,after,8,"FakeSDK")
    assert not w.calls


def test_native_license_fault_echo_is_scrubbed_from_log_and_error():
    w=FakeWorld();w.license_fault=True
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    with pytest.raises(OperationError) as error:
        w.backend.apply(w.op("LicenseAssignmentManager.UpdateAssignedLicense",6,{"license_id":w.plan["license_id"]}))
    assert "LICENCE-SECRET" not in error.value.raw
    assert "LICENCE-SECRET" not in str(w.backend.log)
    assert "InvalidLicense" in error.value.raw


def test_fake_native_backend_restores_across_process_and_resumes_same_plan():
    w=FakeWorld();engine=w.engine(stop_after=8);engine.run()
    report=engine.report()
    backend=LiveBackend(w.backend.credentials,w.backend.read(),w.plan,w.registry,new_password="ESXI-SECRET",handles=w.handles,
                        reader=NS(final_pings=w.pings),refresh=w.refresh,clock=w.clock,sleep=w.clock.sleep,timeouts=w.backend.timeouts,poll_interval=1)
    original=backend._invoke
    def dispatch(op,native,alias,kwargs):
        w.pending=op;return original(op,native,alias,kwargs)
    backend._invoke=dispatch
    restored=SimulationEngine.restore(report,backend=backend,allowed_vcenters=w.registry)
    restored.stop_after=None
    restored.resume()
    assert restored.status=="waiting_exit",restored.report()["error"]
    assert backend.created["registered"] and backend.created["vmks"]
    assert sum(call["method"]=="AddStandaloneHost_Task" for call in w.calls)==1


def test_native_ntp_update_start_and_undo_stop_restore_only_ntpd():
    w=FakeWorld()
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    w.model.snapshot.get("new.base").update(ntpd_running=False,ntpd_policy="off",ntp_servers=["192.0.2.200"])
    w.backend.refresh_before_step(5);before=w.backend.read()
    for method,params in [("HostDateTimeSystem.UpdateDateTimeConfig",{"ntp_servers":w.plan["base"]["ntp_servers"]}),
                          ("HostServiceSystem.UpdateServicePolicy",{"service":"ntpd","policy":"on"}),
                          ("HostServiceSystem.StartService",{"service":"ntpd"})]:
        w.backend.apply(w.op(method,5,params))
    after=w.backend.read()
    w.backend.undo_step(before,after,5,"FakeSDK")
    assert w.backend.read().get("new.base")==before.get("new.base")
    service_calls=[c for c in w.calls if c["method"] in ("UpdateServicePolicy","StartService","StopService")]
    assert service_calls and all(c["kwargs"]["id"]=="ntpd" for c in service_calls)


def test_native_license_undo_restores_explicit_original_inventory_entitlement():
    w=FakeWorld()
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    original=vim.LicenseManager.LicenseInfo(licenseKey="OLD-LICENCE-SECRET",name="vSphere Old",editionKey="esx.old")
    original_id=license_info(original)["id"]
    w.content.licenseManager.licenses.append(original)
    w.model.snapshot.get("new.ownership")["esxi_license_id"]=original_id
    w.backend.refresh_before_step(6);before=w.backend.read()
    w.backend.apply(w.op("LicenseAssignmentManager.UpdateAssignedLicense",6,{"license_id":w.plan["license_id"]}))
    w.backend.undo_step(before,w.backend.read(),6,"FakeSDK")
    assert w.backend.read().get("new.ownership")["esxi_license_id"]==original_id
    assert w.calls[-1]["kwargs"]["licenseKey"]=="OLD-LICENCE-SECRET"
    assert "OLD-LICENCE-SECRET" not in str(w.backend.log)


def test_gate_accepts_equivalent_mor_proxy_wrappers_but_still_binds_stub_and_type():
    w=FakeWorld();w.fresh_managers=True
    w.model.snapshot.get("new.runtime")["maintenance"] = True
    values={k:w.plan["base"].get(k) for k in ("hostname","domain","dns_servers","search_domains")}
    op=w.op("HostNetworkSystem.UpdateDnsConfig",4,{"base":values})
    w.backend.apply(op)
    assert len(w.calls)==1
    native,alias,kwargs=w.backend._prepare(op)
    other_stub=FakeWorld()
    with pytest.raises(OperationError):w.backend._invoke(op,vim.host.NetworkSystem(native._moId,other_stub),alias,kwargs)
    with pytest.raises(OperationError):w.backend._invoke(op,vim.host.ServiceSystem(native._moId,w),alias,kwargs)
    assert len(w.calls)==1
