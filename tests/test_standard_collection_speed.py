from datetime import UTC, datetime, timedelta
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim

from vstacklens.collection.collection_metrics import CollectionMetrics
from vstacklens.collection.collection_plan import CollectionPlan
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector, _PerformanceSampler


def test_collection_metrics_attribute_nested_calls_and_restore_adapter():
    from pyVmomi.SoapAdapter import SoapStubAdapter

    class Adapter(SoapStubAdapter):
        def InvokeMethod(self, mo, info, args, outerStub=None):
            return "value"

    adapter = Adapter(host="offline.invalid")
    metrics = CollectionMetrics()
    metrics.attach(adapter)
    with metrics.phase("host", 1):
        assert adapter.InvokeMethod(None, None, []) == "value"
        with metrics.phase("performance", 2):
            assert adapter.InvokeMethod(None, None, []) == "value"
            metrics.count("query_perf_calls")
    metrics.detach_all()
    assert "InvokeMethod" not in vars(adapter)
    host = metrics.data["stages"]["host"]
    performance = metrics.data["stages"]["performance"]
    assert (host["object_count"], host["soap_calls"]) == (1, 1)
    assert (performance["object_count"], performance["soap_calls"], performance["query_perf_calls"]) == (2, 1, 1)
    assert host["started_at"] <= performance["started_at"] <= performance["finished_at"] <= host["finished_at"]

@pytest.mark.parametrize("size", [2, 4])
def test_portgroup_membership_uses_one_projection_for_all_hosts(size):
    class Stub:
        def InvokeAccessor(self, obj, prop):
            if prop.name == "config":
                return NS(distributedVirtualSwitch=NS(uuid="dvs-1"))
            if prop.name == "key":
                return "dvportgroup-1"
            raise AssertionError("indexed VM membership must not use individual accessors")

    group = vim.dvs.DistributedVirtualPortgroup("dvportgroup-1", Stub())
    vms = [vim.VirtualMachine(f"vm-{i}") for i in range(size)]
    hosts = [NS(_moId=f"host-{i}", vm=[vm]) for i, vm in enumerate(vms)]
    data = {
        vm._GetMoId(): {"runtime.host": host, "runtime.powerState": "poweredOn", "config.template": False, "config.hardware.device": []}
        for vm, host in zip(vms, hosts, strict=True)
    }
    data[group._GetMoId()] = {"vm": vms}
    calls = []

    def read(specs, options):
        calls.append(specs)
        return NS(token=None, objects=[
            NS(obj=obj.obj, propSet=[
                NS(name=name, val=data[obj.obj._GetMoId()][name])
                for prop in spec.propSet for name in prop.pathSet
            ], missingSet=[])
            for spec in specs for obj in spec.objectSet
        ])

    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    content = NS(propertyCollector=NS(RetrievePropertiesEx=read))
    collector._prepare_portgroup_usage_index(content, vim, hosts, vms, [group])
    network = NS(vswitch=[], proxySwitch=[NS(dvsUuid="dvs-1")], portgroup=[], vnic=[])
    for host in hosts:
        usage = collector._host_portgroup_usage_context(host, network, [group])
        assert usage["used_distributed_portgroups"] == {("dvs-1", "dvportgroup-1")}
    assert len(calls) == 1


def test_portgroup_projection_failure_retains_original_fallback():
    def fail(*args):
        raise PermissionError("offline")

    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    content = NS(propertyCollector=NS(RetrievePropertiesEx=fail))
    collector._prepare_portgroup_usage_index(content, vim, [], [vim.VirtualMachine("vm-1")], [])
    assert collector._portgroup_usage_index is None
    assert collector._collection_diagnostics == [
        {"context": "portgroup_usage", "status": "fallback", "error_type": "PermissionError"},
    ]

def test_advanced_options_are_shared_by_syslog_and_core_dump(monkeypatch):
    calls = []

    def options():
        calls.append("QueryOptions")
        return [
            NS(key="Syslog.global.logHost", value="udp://log.invalid:514"),
            NS(key="VMkernel.Boot.autoCreateDumpFile", value=True),
        ]

    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    monkeypatch.setattr(collector, "_host_certificate_info", lambda host: {})
    host = NS(_moId="host-1", name="主机", runtime=NS(connectionState="connected"),
              configManager=NS(advancedOption=NS(QueryOptions=options)))
    properties = collector._host_object(host)["properties"]
    assert properties["syslog_targets"] == ["udp://log.invalid:514"]
    assert properties["host_log_core_dump_configured"] is True
    assert calls == ["QueryOptions"]

def test_performance_batches_split_faults_and_keep_metric_evidence(monkeypatch):
    class Manager:
        def __init__(self, split):
            self.calls = []
            self.split = split
            self.perfCounter = [
                NS(key=1, groupInfo=NS(key="net"), nameInfo=NS(key="errorsRx"), rollupType="summation"),
            ]

        def QueryPerf(self, *, querySpec):
            self.calls.append(querySpec)
            if self.split and len(querySpec) > 1:
                raise TimeoutError("batch fault")
            return [
                NS(entity=spec.entity, sampleInfo=[
                    NS(timestamp=spec.endTime - timedelta(minutes=i), interval=300) for i in range(3)
                ], value=[
                    NS(id=NS(counterId=1, instance="vmnic0"), value=[1, 2, 3])
                ] if spec.metricId[0].instance == "*" else [])
                for spec in reversed(querySpec)
            ]

    hosts = [vim.HostSystem("host-1"), vim.HostSystem("host-2")]
    batch = Manager(split=True)
    sampler = _PerformanceSampler(NS(perfManager=batch), CollectionPlan())
    progress = []
    sampler.preload([], hosts, [], lambda: False, lambda: progress.append("batch"))
    calls = len(batch.calls)
    single = _PerformanceSampler(NS(perfManager=Manager(split=False)), CollectionPlan())
    for host in hosts:
        assert sampler.metric(host, "pnic_error_count") == single.metric(host, "pnic_error_count") == 6
        assert sampler.metric_detail(host, "pnic_error_count") == [{"counter": "net.errorsRx.summation", "value": 6}]
    assert any(len(specs) > 1 for specs in batch.calls)
    assert any(len(specs) == 1 for specs in batch.calls)
    assert len(batch.calls) == calls == len(progress)


@pytest.mark.parametrize("state,template", [("poweredOff", False), ("poweredOn", True)])
def test_off_and_template_vms_do_not_query_performance(state, template):
    def unexpected(*args, **kwargs):
        pytest.fail("excluded VM requested a performance metric")

    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    vm = NS(_moId="vm-1", name="虚拟机", runtime=NS(powerState=state), config=NS(template=template))
    props = collector._vm_object(vm, vim, NS(metric=unexpected))["properties"]
    assert props["cpu_ready_percent"] is None and props["swap_or_balloon_mb"] is None


def test_power_off_history_is_paged_once_and_grouped_by_vm():
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    vm, other = vim.VirtualMachine("vm-1"), vim.VirtualMachine("vm-2")
    now = datetime.now(UTC)

    def event(ref, days):
        return vim.event.VmPoweredOffEvent(vm=vim.event.VmEventArgument(vm=ref), createdTime=now - timedelta(days=days))

    pages = iter([[event(vm, 8)], [event(other, 1), event(vm, 2)], []])
    calls = []

    def create(*, filter):
        calls.append("create")
        assert list(filter.eventTypeId) == ["VmPoweredOffEvent"]
        assert filter.time.endTime - filter.time.beginTime == timedelta(days=370)
        return NS(RewindCollector=lambda: calls.append("rewind"),
                  ReadNextEvents=lambda maxCount: next(pages), DestroyCollector=lambda: calls.append("destroy"))

    content = NS(eventManager=NS(CreateCollectorForEvents=create))
    collector._power_off_events = collector._read_power_off_events(content, {"vm-1"}, lambda: None)
    assert collector._powered_off_days(vm, "poweredOff") == 2
    assert collector._powered_off_days(other, "poweredOff") is None
    assert calls == ["create", "rewind", "destroy"]

@pytest.mark.parametrize("status", [404, 503])
def test_storage_policy_reuses_tls_and_stops_after_endpoint_failure(monkeypatch, status):
    import json

    connections = []
    requests = []
    responses = iter([
        (201, json.dumps("fixture-session")), (200, json.dumps({"overall_compliance": "COMPLIANT", "disks": {}})), (status, "{}"),
    ])

    class Connection:
        def __init__(self, *args, context, **kwargs):
            assert context.verify_mode == 0
            connections.append(self)

        def request(self, method, path, *, headers):
            requests.append((method, path, dict(headers)))

        def getresponse(self):
            code, body = next(responses)
            return NS(status=code, reason="fixture", read=lambda: body.encode())

        def close(self):
            pass

    monkeypatch.setattr("vstacklens.collection.pyvmomi_collector.http.client.HTTPSConnection", Connection)
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    collector._service_instance = NS()

    def vm(key, datastore_type):
        return NS(_moId=key, datastore=[NS(summary=NS(type=datastore_type))])

    assert collector._rest_storage_policy_compliance(vm("vm-0", "VMFS"))["collection_status"] == "not_applicable"
    assert collector._rest_storage_policy_compliance(vm("vm-1", "vsan"))["collection_status"] == "collected"
    assert collector._rest_storage_policy_compliance(vm("vm-2", "vsan"))["overall_compliance"] is None
    assert collector._rest_storage_policy_compliance(vm("vm-3", "vsan"))["disks"] is None
    assert collector._rest_policy_skipped == {"vm-3"}
    assert len(connections) == 1 and len(requests) == 3
    assert [item[0] for item in requests] == ["POST", "GET", "GET"]
    assert all(item[2].get("vmware-api-session-id") == "fixture-session" for item in requests[1:])
    assert collector._collection_warnings == []


def test_pbm_rollup_is_observation_only_and_does_not_claim_disk_coverage():
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    queries = []

    def query(*, status):
        queries.append(status)
        if status == "nonCompliant":
            return [NS(key="vm-1"), NS(key="vm-2")]
        if status == "compliant":
            return [NS(key="vm-2")]
        return []

    def unexpected(*args, **kwargs):
        pytest.fail("storage policy collection triggered compliance recomputation")

    manager = NS(QueryByRollupComplianceStatus=query, CheckCompliance=unexpected, FetchComplianceResult=unexpected)
    result = collector._read_pbm_rollup(manager, [NS(_moId=f"vm-{n}", name=f"虚拟机 {n}") for n in (1, 2)], "pbm-fixture")
    assert queries == ["compliant", "nonCompliant", "outOfDate", "notApplicable", "unknown"]
    assert result["collection_status"] == "partial" and result["coverage"] == "rollup_only"
    assert result["noncompliant_count"] == 1
    assert result["items"][0]["entity_id"] == "vm-1"

def test_host_certificates_prefer_pem_then_certificate_manager(monkeypatch):
    import ssl

    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    expiry = datetime(2099, 1, 1, tzinfo=UTC)
    seen = []

    def decode(der):
        seen.append(der)
        return {"notAfter": expiry, "subject": ((("commonName", "ESXi"),),), "issuer": ((("commonName", "CA"),),)}

    monkeypatch.setattr(collector, "_decode_der_certificate", decode)
    monkeypatch.setattr(collector, "_tls_certificate_info", lambda *args, **kwargs: pytest.fail("network certificate probe"))
    pem = ssl.DER_cert_to_PEM_cert(b"offline-fixture").encode("ascii")
    parsed = collector._host_certificate_info(NS(config=NS(certificate=list(pem))))
    assert seen == [b"offline-fixture"]
    assert (parsed["probe_method"], parsed["not_after"], parsed["subject"]) == ("vCenter 主机配置", "2099-01-01", "commonName=ESXi")
    manager = NS(certificateInfo=NS(notAfter=expiry, subject="CN=ESXi", issuer="CN=CA"))
    result = collector._host_certificate_info(NS(config=NS(certificate=b"bad"), configManager=NS(certificateManager=manager)))
    assert (result["probe_method"], result["not_after"], result["issuer"]) == ("vCenter 主机配置", "2099-01-01", "CN=CA")


def test_failed_host_certificate_probes_stop_after_three_hosts(monkeypatch):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    calls = []

    def unavailable(endpoint, **kwargs):
        calls.append(endpoint)
        return {"days_remaining": None}

    monkeypatch.setattr(collector, "_tls_certificate_info", unavailable)
    for n in range(4):
        result = collector._host_certificate_info(NS(name=f"host-{n}.invalid"))
        assert result["days_remaining"] is None
    assert calls == [f"host-{n}.invalid" for n in range(3)]
    assert collector._host_certificate_stop == "consecutive_failures"
    assert collector._host_certificate_skipped == 1

def test_soap_timeout_retries_and_renews_session_once(monkeypatch):
    from pyVmomi import vim
    from vstacklens.collection.soap_read_recovery import SoapReadRecovery

    metrics = CollectionMetrics()
    calls = []
    responses = iter((TimeoutError("offline"), vim.fault.NotAuthenticated(), "observed"))
    reconnects = []

    def invoke(*args, **kwargs):
        calls.append("Fetch")
        value = next(responses)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr("vstacklens.collection.soap_read_recovery.wait_for_retry", lambda *args: None)
    stub = NS(InvokeMethod=invoke)
    recovery = SoapReadRecovery(stub, 2, lambda: False, metrics, lambda: reconnects.append("login"))
    assert stub.InvokeMethod(None, NS(wsdlName="Fetch"), []) == "observed"
    assert len(calls) == 3 and reconnects == ["login"]
    assert metrics.data["soap_retries"] == metrics.data["soap_relogin_attempts"] == metrics.data["soap_relogins"] == 1
    recovery.detach()
    assert stub.InvokeMethod is invoke


def test_cursor_pages_are_not_replayed_after_timeout():
    from vstacklens.collection.soap_read_recovery import SoapReadRecovery

    calls = []

    def invoke(*args, **kwargs):
        calls.append("ReadNextEvents")
        raise TimeoutError("page response lost")

    stub = NS(InvokeMethod=invoke)
    metrics = CollectionMetrics()
    SoapReadRecovery(stub, 2, lambda: False, metrics)
    with pytest.raises(TimeoutError):
        stub.InvokeMethod(None, NS(wsdlName="ReadNextEvents"), [])
    assert calls == ["ReadNextEvents"] and metrics.data["soap_retries"] == 0


def test_soap_relogin_reuses_the_verified_endpoint_and_updates_the_adapter(monkeypatch):
    from pyVim import connect

    collector = PyVmomiCollector("offline.invalid", "fake", "fake", timeout=17)
    metrics = collector._metrics = CollectionMetrics()
    received = []
    opened = []
    previous = object()
    active = [previous]
    stub = NS(version="vim.version.version7", cookie="old", DropConnections=lambda: opened.append("old closed"))
    stub.SetSessionId = lambda session: setattr(stub, "session_id", session)
    renewed = NS(
        version=stub.version, cookie="renewed", GetSessionId=lambda: "new",
        DropConnections=lambda: opened.append("new closed"),
    )
    replacement = NS(_stub=renewed, RetrieveContent=lambda: NS(about=NS(instanceUuid="vc-1")))

    def connect_to_target(**kwargs):
        received.append(kwargs)
        active[0] = replacement
        return replacement

    monkeypatch.setattr(connect, "Connect", connect_to_target)
    monkeypatch.setattr(connect, "GetSi", lambda: active[0])
    monkeypatch.setattr(connect, "SetSi", lambda value: active.__setitem__(0, value))
    collector._renew_soap_session(stub, None, "vc-1")
    assert received[0]["version"] == stub.version and received[0]["httpConnectionTimeout"] == 17
    assert stub.session_id == "new" and stub.cookie == "renewed"
    assert active[0] is previous and opened == ["old closed", "new closed"]
    assert metrics.data["stages"]["connection"]["object_count"] == 1


def test_inventory_reopens_session_bound_view_after_relogin():
    from vstacklens.collection.soap_read_recovery import SoapReadRecovery

    calls = []

    class Stub:
        def InvokeMethod(self, obj, info, args, outerStub=None):
            name = info.wsdlName
            calls.append((name, obj._moId))
            if name == "Fetch":
                if obj._moId == "old-view":
                    raise vim.fault.NotAuthenticated()
                return ["observed"]

        def InvokeAccessor(self, obj, info):
            return self.InvokeMethod(obj, NS(wsdlName="Fetch"), ())

    stub = Stub()
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    metrics = CollectionMetrics()
    collector._soap_recovery = SoapReadRecovery(stub, 2, lambda: False, metrics, lambda: calls.append(("Login", None)))
    views = iter(("old-view", "new-view"))

    def create_view(*args):
        key = next(views)
        calls.append(("CreateContainerView", key))
        return vim.view.ContainerView(key, stub)

    content = NS(viewManager=NS(CreateContainerView=create_view), rootFolder=NS())
    assert collector._collect_view(content, vim.VirtualMachine, lambda item: item) == ["observed"]
    assert calls == [
        ("CreateContainerView", "old-view"), ("Fetch", "old-view"), ("Login", None),
        ("CreateContainerView", "new-view"), ("Fetch", "new-view"), ("DestroyView", "new-view"),
    ]
    assert metrics.data["soap_relogins"] == 1


def test_failed_soap_relogin_stops_further_requests_and_records_reason():
    from vstacklens.collection.soap_read_recovery import CollectionSessionLost, SoapReadRecovery

    calls = []

    def invoke(*args, **kwargs):
        calls.append("request")
        raise vim.fault.NotAuthenticated()

    def relogin():
        raise TimeoutError("offline")

    stub = NS(InvokeMethod=invoke)
    metrics = CollectionMetrics()
    SoapReadRecovery(stub, 2, lambda: False, metrics, relogin)
    for _ in range(2):
        with pytest.raises(CollectionSessionLost, match="重新登录失败"):
            stub.InvokeMethod(None, NS(wsdlName="Fetch"), [])
    assert calls == ["request"]
    assert metrics.data["soap_relogin_attempts"] == 1 and metrics.data["soap_relogins"] == 0
    assert "TimeoutError" in metrics.data["soap_session_failure"]


def test_cancellation_stops_soap_recovery_before_retry(monkeypatch):
    from vstacklens.collection.property_snapshot import SnapshotCancelledError
    from vstacklens.collection.soap_read_recovery import SoapReadRecovery

    calls = []

    def invoke(*args, **kwargs):
        calls.append("request")
        raise TimeoutError("offline")

    stub = NS(InvokeMethod=invoke)
    metrics = CollectionMetrics()
    SoapReadRecovery(stub, 2, lambda: bool(calls), metrics)
    with pytest.raises(SnapshotCancelledError):
        stub.InvokeMethod(None, NS(wsdlName="RetrieveContent"), [])
    assert calls == ["request"] and metrics.data["soap_retries"] == 0

@pytest.mark.parametrize("name,extension,kind,product,vendor,role", [
    ("vCLS-4c4c4544-0044-5810-8055-b7c04f4b4133", "com.customer.app", None, None, None, "vcls"),
    ("新式服务", "VirtualCenter", "vcls-entity", None, None, "vcls"),
    ("SupervisorControlPlaneVM (1)", "com.vmware.vim.eam", "cluster-agent", None, None, "supervisor_control_plane"),
    ("工作节点", "com.vmware.vcenter.wcp", "VirtualMachine", None, None, "vks_node"),
    ("控制节点", None, None, "Avi Cloud Controller", "Avi Networks, Inc.", "avi_controller"),
    ("数据面", None, None, "Avi Service Engine", "Avi Networks, Inc.", "avi_service_engine"),
    ("管理节点", None, None, "nsx-unified-appliance", "VMware, Inc.", "nsx_manager"),
    ("改名的 vCenter", None, None, None, None, "vcsa"),
])
def test_standard_and_deep_use_shared_system_vm_evidence(name, extension, kind, product, vendor, role):
    from vstacklens.deep.system_vms import system_vm_reason, vm_identity
    from vstacklens.inventory.system_vm import classify_system_vm

    address = "vc.invalid"
    vm = NS(
        _moId="vm-1", name=name,
        config=NS(
            managedBy=NS(extensionKey=extension, type=kind) if extension else None,
            vAppConfig=NS(product=[NS(name=product, vendor=vendor)]) if product else None,
        ),
        guest=NS(hostName=address) if role == "vcsa" else None,
    )
    identity = vm_identity(vm)
    shared = classify_system_vm(name, identity, vcenter_addresses=(address,))
    assert shared.recognized and shared.role == role
    assert system_vm_reason(name, identity, vcenter_ref=address) == shared.reason
    collector = PyVmomiCollector(address, "fake", "fake")
    assert collector._vm_object(vm, vim)["properties"]["is_system_vm"] is True

def test_datastore_latency_rounds_only_the_display():
    from vstacklens.findings.evidence_builder import EvidenceBuilder
    from vstacklens.inventory.canonical_models import CanonicalObject

    datastore = CanonicalObject(object_type="Datastore", object_key="ds-1", object_name="存储", object_path="存储")
    source = {"latency_avg_ms": 5.07778, "latency_host_name": "主机", "latency_operation": "读取"}
    result = EvidenceBuilder()._evidence_vsl_ds_003(datastore, source)
    assert "5.1 毫秒" in result["evidence_summary_zh"]
    assert result["observed_detail"]["latency_avg_ms"] == source["latency_avg_ms"]
