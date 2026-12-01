from __future__ import annotations

from datetime import UTC, datetime
import json
from types import SimpleNamespace as N

import pytest

from vstacklens.vsan_expansion.fixtures import load_scene
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.readers.guard import query
from vstacklens.vsan_expansion.readers.live import Cancelled, Credentials, LiveReader, endpoint
from vstacklens.vsan_expansion.readers.normalize import derived_health, effective_policy, license_info, plain
from vstacklens.vsan_expansion.readers.powercli import SCRIPT, PowerCli, flatten_driver_info, ping_reply


def reader(**kwargs):
    return LiveReader(Credentials("vc.example.test", "engineer", "fixture-only-secret"), connector=lambda **k: None,
                      disconnector=lambda s: None, **kwargs)


@pytest.mark.parametrize("method", ["CreateVM_Task", "UpdateDnsConfig", "MoveInto_Task", "InitializeDiskMappings", "CheckAddHostEvc_Task", "RefreshStorageSystem", "SetServicePolicy"])
def test_gate_refuses_writes_and_tasks(method):
    with pytest.raises(PermissionError):
        query(N(), method)


@pytest.mark.parametrize("method", ["QueryClusterHealthSummary", "VsanQueryVcClusterHealthSummary"])
@pytest.mark.parametrize("flag", [None, False])
def test_health_aliases_cannot_omit_cache_flag(method, flag):
    with pytest.raises(PermissionError):
        query(N(), method, **({} if flag is None else {"fetchFromCache": flag}))


def test_gate_health_cache_read_does_not_retry_without_flag():
    calls = []
    def call(**kwargs):
        calls.append(kwargs)
        raise TypeError("fetchFromCache is not supported")
    with pytest.raises(TypeError):
        query(N(QueryClusterHealthSummary=call), "QueryClusterHealthSummary", fetchFromCache=True)
    assert calls == [{"fetchFromCache": True}]


def test_sdk_contracts_exist_and_no_allowed_call_returns_task():
    import vsanapiutils  # registers locally shipped vSAN types, no connection
    from pyVmomi import vim, pbm
    from vstacklens.vsan_expansion.readers.guard import READ_METHODS
    pairs = [(vim.ServiceInstance, "RetrieveContent"), (vim.ServiceInstance, "CurrentTime"),
             (vim.view.ViewManager, "CreateContainerView"), (vim.view.ContainerView, "Destroy"),
             (vim.host.NetworkSystem, "QueryNetworkHint"), (vim.host.VsanSystem, "QueryDisksForVsan"),
             (vim.host.VsanSystem, "QueryHostStatus"), (vim.host.DateTimeSystem, "QueryDateTime"),
             (vim.host.StorageSystem, "RetrieveDiskPartitionInfo"), (vim.LicenseAssignmentManager, "QueryAssignedLicenses"),
             (vim.cluster.VsanVcClusterConfigSystem, "GetConfigInfoEx"), (vim.cluster.VsanVcClusterHealthSystem, "QueryClusterHealthSummary"),
             (vim.cluster.VsanObjectSystem, "QuerySyncingVsanObjectsSummary"), (vim.cluster.VsanSpaceReportSystem, "QuerySpaceUsage"),
             (vim.cluster.VsanVcStretchedClusterSystem, "GetWitnessHosts"), (pbm.ServiceInstance, "RetrieveContent"),
             (pbm.compliance.ComplianceManager, "QueryByRollupComplianceStatus"), (vim.DistributedVirtualSwitch, "FetchPorts")]
    pairs.extend([(vim.host.BootDeviceSystem, "QueryBootDevices"), (vim.SearchIndex, "FindByUuid")])
    assert {name for _, name in pairs} == READ_METHODS
    for cls, name in pairs:
        result = cls._GetMethodInfo(name).result
        assert not issubclass(result, vim.Task)


def test_gate_rejects_task_result_even_if_allowed_name():
    from pyVmomi import vim
    class Misdeclared:
        @staticmethod
        def _GetMethodInfo(name):
            return N(result=vim.Task)
        def QueryDateTime(self):
            pytest.fail("task must not run")
    with pytest.raises(PermissionError, match="返回 Task"):
        query(Misdeclared(), "QueryDateTime")


def test_destroy_exception_is_only_a_query_view():
    with pytest.raises(PermissionError, match="查询 View"):
        query(N(Destroy=lambda: pytest.fail("must not execute")), "Destroy")


def test_container_view_destroy_uses_actual_sdk_alias():
    from pyVmomi import vim
    class Stub:
        calls = []
        def InvokeMethod(self, obj, info, arguments):
            self.calls.append(info.wsdlName)
            return None
    stub = Stub()
    view = vim.view.ContainerView("view-test", stub)
    query(view, "Destroy")
    assert stub.calls == ["DestroyView"]


def test_credentials_never_repr_or_fault_archive():
    c = Credentials("vc", "user", "do-not-store-this")
    assert "do-not-store-this" not in repr(c)
    r = reader()
    s = Snapshot()
    def failed():
        raise RuntimeError("fixture-only-secret was rejected")
    r._capture(s, "new.connection", ["test read"], failed)
    assert "fixture-only-secret" not in json.dumps(s.to_dict())
    assert "RuntimeError" in s.reads["new.connection"].error
    assert s.reads["new.connection"].explanation


def test_reader_capture_preserves_unknown_not_healthy():
    s = Snapshot()
    reader()._capture(s, "new.disks", ["SDK"], lambda: None)
    assert not s.known("new.disks")
    assert s.get("new.disks") is None


def test_cancel_prevents_even_attempting_read():
    r = reader(cancelled=lambda: True)
    with pytest.raises(Cancelled):
        r._capture(Snapshot(), "x", ["test"], lambda: pytest.fail("must not read"))


def test_discovery_closes_session_on_inventory_failure(monkeypatch):
    closed = []
    r = reader()
    service = object()
    monkeypatch.setattr(r, "_connect", lambda *a: (service, object()))
    monkeypatch.setattr(r, "_discover_connected", lambda s: (_ for _ in ()).throw(RuntimeError("no inventory")))
    r.disconnector = closed.append
    snap = r.discover()
    assert closed == [service]
    assert snap.failures == ["vc.about"]


@pytest.mark.parametrize("version", ["6.7.0", "9.0.0"])
def test_unsupported_vcenter_stops_before_inventory_or_newhost(monkeypatch, version):
    r = reader()
    service = object()
    content = N(about=N(version=version, build="1", instanceUuid="vc-id", apiVersion=version))
    calls = []
    monkeypatch.setattr(r, "_connect", lambda *a: (calls.append(a) or service, content))
    monkeypatch.setattr(r, "_objects", lambda *a: pytest.fail("unsupported version must not read inventory"))
    snap = r.read("cluster", "new.example.test", "second-secret")
    assert len(calls) == 1
    assert snap.get("vc.about")["version"] == version
    assert snap.get("vc.support")["supported"] is False
    assert "new.connection" not in snap.reads


@pytest.mark.parametrize("raw,expected", [([{"Received": 1}], True), ([{"PacketsReceived": 0}], False), ([{"Summary": {"Received": 0}}], False), ([{"unknown": "green"}], None)])
def test_probe_reply_only_explicit_packet_counts(raw, expected):
    assert ping_reply(raw) is expected


def test_probe_requires_existing_role_vmk_and_uses_three_packets():
    class Bridge:
        calls = []
        def run(self, *args, **kwargs):
            self.calls.append((args, kwargs))
            return [{"Received": 0}]
    bridge = Bridge()
    r = reader(powercli=bridge)
    result = r.probe(load_scene("standard"), "vsan", "198.18.30.14")
    assert result["reply"] is False and result["packets"] == 3
    assert result["source_vmk"] == "vmk2"
    assert bridge.calls[0][0][-1] == "ping"
    assert bridge.calls[0][1] == {"ip": "198.18.30.14", "vmk": "vmk2"}
    assert "count=3" in SCRIPT
    assert "SSH" not in SCRIPT
    assert SCRIPT.count("Set-PowerCLIConfiguration") == 1
    assert "Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCEIP $false -Scope Session -Confirm:$false" in SCRIPT
    with pytest.raises(ValueError, match="找不到"):
        r.probe(load_scene("standard"), "vsan", "203.0.113.14")
    assert len(bridge.calls) == 1


def test_powercli_rejects_arbitrary_command_before_runtime():
    with pytest.raises(PermissionError):
        PowerCli().run("vc", "user", "secret", "host-1", "esxi", "set")


def test_powercli_device_name_is_never_a_hardware_model():
    result = flatten_driver_info({"nics": [{"device": "vmnic0", "status": "ok", "data": [{"Name": "vmnic0"}]}]})
    assert result["nics"][0]["model"] is None
    assert result["nics"][0]["driver"] is None


def test_powercli_unwraps_explicit_nicinfo_array_without_guessing():
    result = flatten_driver_info({"nics": [{"device": "vmnic0", "status": "ok", "data": [{"NICInfo": [{"Description": "Intel X710", "DriverInfo": {"Driver": "ixgben", "Version": "1", "FirmwareVersion": "2"}}]}]}]})
    assert result["nics"][0]["model"] == "Intel X710"
    assert result["nics"][0]["driver"] == "ixgben 1"


def test_disk_partition_and_eligibility_are_independent_readonly_calls():
    def disk(name):
        return N(canonicalName=name, devicePath="/vmfs/devices/disks/" + name, vendor="vendor", model="SSD", serialNumber=name,
                 capacity=N(block=2000, blockSize=512), ssd=True, localDisk=True)
    disk1, disk2 = disk("naa.test1"), disk("naa.test2")
    calls = []
    def qualify():
        calls.append("QueryDisksForVsan")
        return [N(disk=disk1, state="eligible", error=None), N(disk=disk2, state="ineligible", error=N(msg="partition found"))]
    def partitions(**kw):
        calls.append("RetrieveDiskPartitionInfo")
        return [N(deviceName=disk1.devicePath, spec=N(partition=[])), N(deviceName=disk2.devicePath, spec=N(partition=[N(type="vmfs")]))]
    host = N(config=N(storageDevice=N(scsiLun=[disk1, disk2]), vsanHostConfig=N(storageInfo=N(diskMapping=[]))),
             configManager=N(vsanSystem=N(QueryDisksForVsan=qualify), storageSystem=N(RetrieveDiskPartitionInfo=partitions, fileSystemVolumeInfo=N(mountInfo=[]))))
    rows = reader()._disks(host)
    assert calls == ["QueryDisksForVsan", "RetrieveDiskPartitionInfo"]
    assert rows[0]["eligible"] is True and rows[0]["partitions"] is False and rows[0]["boot"] is False
    assert rows[1]["eligible"] is False and rows[1]["partitions"] is True
    assert "partition found" in rows[1]["reasons"]


def test_missing_partition_information_is_not_empty_partition_table():
    disk = N(canonicalName="naa.x", devicePath="path", capacity=N(block=1, blockSize=512), ssd=True)
    host = N(config=N(storageDevice=N(scsiLun=[disk]), vsanHostConfig=N(storageInfo=N(diskMapping=[]))),
             configManager=N(vsanSystem=N(QueryDisksForVsan=lambda: [N(disk=disk, state="eligible")]), storageSystem=N(RetrieveDiskPartitionInfo=lambda **k: [], fileSystemVolumeInfo=N(mountInfo=[]))))
    row = reader()._disks(host)[0]
    assert row["partitions"] is None and row["boot"] is None


@pytest.mark.parametrize("physical", [None, [], [{"hostname": "host"}], [{"hostname": "host", "disks": []}], [{"hostname": "host", "disks": [{"name": "naa.test"}]}]])
def test_missing_disk_health_is_unknown(physical):
    result = derived_health({"groups": [], "physicalDisksHealth": physical})
    assert result["disks"]["issues"] is None


def test_known_disk_failure_preserved_even_if_other_disk_unknown():
    result = derived_health({"groups": [], "physicalDisksHealth": [{"hostname": "esxi", "disks": [{"name": "naa.1", "summaryHealth": "red"}, {"name": "naa.2"}]}]})
    assert len(result["disks"]["issues"]) == 1
    assert "naa.1" in result["disks"]["issues"][0]


@pytest.mark.parametrize("test_id,status,expected", [("kmscertificate", "yellow", None), ("kmshealth", "red", None), ("kmsconnectivity", "yellow", None), ("kmsconnectivity", "red", False), ("kmsconnectivity", "green", True)])
def test_kms_only_explicit_connectivity_test_proves_connection_state(test_id, status, expected):
    result = derived_health({"groups": [{"groupTests": [{"testId": test_id, "testName": test_id, "testHealth": status}]}]})
    assert result["kms"]["healthy"] is expected


def test_derived_objects_and_partition_require_actual_evidence():
    absent = derived_health({"groups": []})
    assert absent["objects"]["categories"] is None and absent["partition"]["partitioned"] is None
    observed = derived_health({"groups": [{"groupTests": [{"testId": "clusterpartition", "testHealth": "green"}]}],
                               "objectHealth": {"objectHealthDetail": [{"health": "healthy", "numObjects": 100}, {"health": "inaccessible", "numObjects": 2}]}})
    assert observed["partition"]["partitioned"] is False
    assert observed["objects"]["categories"] == {"healthy": 100, "inaccessible": 2}


def test_inherited_dvs_policy_uses_parent_not_child_placeholder():
    parent = {"vlan": {"inherited": False, "vlanId": 30}, "uplinkTeamingPolicy": {"policy": {"value": "loadbalance_srcid"}}}
    child = {"vlan": {"inherited": True, "vlanId": 0}, "uplinkTeamingPolicy": {"policy": {"inherited": True, "value": "placeholder"}}}
    result = effective_policy(child, parent)
    assert result["vlan"]["vlanId"] == 30
    assert result["uplinkTeamingPolicy"]["policy"]["value"] == "loadbalance_srcid"


def test_license_never_serializes_key_or_assumes_unknown_unit():
    info = N(name="vSAN Enterprise", editionKey="vsan.enterprise", licenseKey="AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", costUnit="TiB", total=10, used=6,
             properties=[N(key="productversion", value="8.0")])
    row = license_info(info)
    assert row["product"] == "vsan" and row["unit"] == "unknown"
    assert row["remaining"] == 4 and row["expiry_known"] is False
    assert "AAAAA" not in json.dumps(row)


def test_evc_unsupported_expression_returns_unknown_not_pass():
    feature = N(key="cpuid.avx", value="1")
    mode = N(key="intel-test", vendor="intel", featureCapability=[feature], featureMask=[N()], featureRequirement=[])
    new = N(config=N(featureCapability=[feature]), hardware=N(cpuPkg=[N(vendor="GenuineIntel")]), summary=N(maxEVCModeKey="intel-test"))
    target = N(summary=N(currentEVCModeKey="intel-test"))
    assert reader()._evc(new, target, [mode])["evc_compatible"] is None


def test_evc_complete_numeric_requirements_compare_without_task():
    mode = N(key="intel-test", vendor="intel", featureCapability=[N(key="x", value="1")], featureMask=[], featureRequirement=[])
    new = N(config=N(featureCapability=[N(key="x", value="0")]), hardware=N(cpuPkg=[N(vendor="GenuineIntel")]), summary=N())
    assert reader()._evc(new, N(summary=N(currentEVCModeKey="intel-test")), [mode])["evc_compatible"] is False


def test_endpoint_rejects_embedded_secret_and_plain_http():
    assert endpoint("https://vc.example.test/") == "vc.example.test"
    with pytest.raises(ValueError):
        endpoint("https://user:secret@vc.example.test")
    with pytest.raises(ValueError):
        endpoint("http://vc.example.test")


def test_vsan_negotiation_uses_explicit_context_and_no_global_ssl_change(monkeypatch):
    import ssl
    import vsanapiutils
    import vstacklens.vsan_expansion.readers.live as module
    calls = []
    class Response:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def read(self):
            return b'<namespaces><namespace><name>urn:vim25</name><version>invalid</version></namespace><namespace><name>urn:vsan</name><version>8.0.0.3</version></namespace></namespaces>'
    original_ssl = ssl._create_default_https_context
    monkeypatch.setattr(module, "urlopen", lambda url, **kwargs: (calls.append((url, kwargs)) or Response()))
    monkeypatch.setattr(vsanapiutils, "getVsanVersionFromNamespace", lambda version, local: "vsan.version.version14" if version == "8.0.0.3" else None)
    monkeypatch.setattr(vsanapiutils, "GetVsanVcMos", lambda stub, **kwargs: {})
    r = reader()
    r._si = N(_stub=object())
    s = Snapshot()
    assert r._vsan_objects(s) == {}
    assert s.get("vc.vsan_version") == "vsan.version.version14"
    assert calls[0][0].endswith("/sdk/vsanServiceVersions.xml")
    assert calls[0][1]["context"].verify_mode == ssl.CERT_NONE
    assert ssl._create_default_https_context is original_ssl


@pytest.mark.parametrize("health_failure", [False, True])
def test_cluster_uses_actual_mos_keys_and_cached_health_only(monkeypatch, health_failure):
    r = reader()
    r._inventory = []
    r._content = N(extensionManager=N(extensionList=[]))
    monkeypatch.setattr(r, "_datacenter", lambda target: N(name="DC", _moId="datacenter-2"))
    s = load_scene("standard")
    peers = [N(_moId=f"host-{n}", name=f"esxi{n}", hardware=N(systemInfo=N(model="server")), config=N(vsanHostConfig=N()), configIssue=[], triggeredAlarmState=[]) for n in (11, 12, 13)]
    target = N(_moId="domain-c8", name="cluster", summary=N(currentEVCModeKey="intel-test"), configurationEx=N(vsanConfigInfo=N(enabled=True, defaultConfig=N(autoClaimStorage=False))), configIssue=[], triggeredAlarmState=[])
    calls = []
    def health(**kwargs):
        calls.append(kwargs)
        if health_failure:
            raise TypeError("cache flag unsupported")
        return {"timestamp": datetime.now(UTC).isoformat(), "groups": [{"groupTests": [{"testId": "clusterpartition", "testName": "partition", "testHealth": "green"}]}],
                "objectHealth": {"objectHealthDetail": [{"health": "healthy", "numObjects": 1}]},
                "physicalDisksHealth": [{"hostname": "esxi11", "disks": [{"name": "disk", "summaryHealth": "green"}]}]}
    mos = {
        "vsan-cluster-config-system": N(GetConfigInfoEx=lambda **kwargs: {"enabled": True, "vsanEsaEnabled": False, "dataEncryptionConfig": {"encryptionEnabled": False}, "dataEfficiencyConfig": {"dedupEnabled": False, "compressionEnabled": False}}),
        "vsan-stretched-cluster-system": N(GetWitnessHosts=lambda **kwargs: []),
        "vsan-cluster-health-system": N(QueryClusterHealthSummary=health),
        "vsan-cluster-object-system": N(QuerySyncingVsanObjectsSummary=lambda **kwargs: N(totalObjectsToSync=0, totalBytesToSync=0)),
        "vsan-cluster-space-report-system": N(QuerySpaceUsage=lambda **kwargs: N(totalCapacityB=1000, freeCapacityB=500))}
    r._cluster(s, target, peers, mos)
    assert calls == [{"cluster": target, "fetchFromCache": True}] * (2 if health_failure else 1)
    assert s.get("cluster.resync")["count"] == 0
    assert s.get("cluster.capacity")["used_percent"] == 50
    assert s.known("cluster.health") is not health_failure
    assert s.get("cluster.identity")["esa"] is False
