from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime, timedelta
import ssl
from types import SimpleNamespace as NS

import pytest
from pyVmomi import VmomiSupport, vim, vmodl

from vstacklens.disk_maintenance.checks.rules import precheck
from vstacklens.disk_maintenance.executor.operations import ADD, CLEAR, ENTER, EXIT, HEALTH, LED_OFF, LED_ON, REMOVE, RESCAN
from vstacklens.disk_maintenance.model import ACCESS, FULL, supported_version
from vstacklens.disk_maintenance.readers import Credentials, LiveReader
from vstacklens.disk_maintenance.readers.guard import query
from vstacklens.disk_maintenance.readers.normalize import inventory

PASSWORD = "reading-test-fake-password"
COOKIE = "reading-test-fake-session"


def sdk_disk(name, *, ssd=True, slot="Slot 2", vsan=True):
    return vim.host.ScsiDisk(canonicalName=name, uuid="uuid-" + name, serialNumber="serial-" + name, lunType="disk",
                           model="Drive fixture", capacity=vim.host.DiskDimensions.Lba(
                               block=VmomiSupport.long(7501476528), blockSize=512),
                           devicePath="/vmfs/devices/disks/" + name, ssd=ssd,
                           operationalState=["ok"], physicalLocation=[slot] if slot else [],
                           vsanDiskInfo=vim.vsan.host.VsanDiskInfo(vsanUuid="vsan-" + name) if vsan else None)


def fake_reader(version="8.0.3", *, no_sync=False, vxrail=False, with_vm=False, object_health_detail=None):
    calls = []
    def named(name, value):
        def method(**kwargs):
            calls.append((name, kwargs))
            if isinstance(value, Exception):
                raise value
            return value
        return method
    cache, disk, peer, spare = (sdk_disk("naa." + key, vsan=key != "spare") for key in ("cache", "old", "peer", "spare"))
    qual = [vim.vsan.host.DiskResult(disk=d, state="inUse") for d in (cache, disk, peer)]
    qual.append(vim.vsan.host.DiskResult(disk=spare, state="ineligible",
        error=vim.fault.DiskHasPartitions(device=spare.canonicalName,
             faultMessage=[vmodl.LocalizableMessage(key="disk.hasPartitions", message=f"已有分区 {PASSWORD} {COOKIE}")])))
    mapping = vim.vsan.host.DiskMapping(ssd=cache, nonSsd=[disk, peer])
    host = NS(_moId="host-01", name="esxi01", runtime=NS(connectionState="connected", inMaintenanceMode=False),
              hardware=NS(systemInfo=NS(uuid="hardware-01", model="VxRail" if vxrail else "VMware Virtual Platform")),
              config=NS(product=NS(version=version, build="24022510"), lockdownMode="lockdownDisabled",
                        storageDevice=NS(scsiLun=[cache, disk, peer, spare]),
                        vsanHostConfig=NS(storageInfo=NS(diskMapping=[mapping], autoClaimStorage=False))),
              vm=[NS(_moId="vm-1", name="vm fixture", runtime=NS(powerState="poweredOn"),
                     config=NS(hardware=NS(device=[])))] if with_vm else [])
    part_table = [NS(deviceName=d.devicePath, spec=NS(partition=[])) for d in (cache, disk, peer)]
    part_table += [NS(deviceName=spare.devicePath, spec=NS(partition=[NS(partition=1, type="vmfs", startSector=2048, endSector=4095)]))]
    host.configManager = NS(
        vsanSystem=NS(QueryDisksForVsan=named("QueryDisksForVsan", qual),
                      QueryHostStatus=named("QueryHostStatus", vim.vsan.host.ClusterStatus(uuid="cluster-01", nodeUuid="node-01"))),
        storageSystem=NS(RetrieveDiskPartitionInfo=named("RetrieveDiskPartitionInfo", part_table),
                         fileSystemVolumeInfo=NS(mountInfo=[])),
        bootDeviceSystem=NS(QueryBootDevices=named("QueryBootDevices", NS(currentBootDeviceKey="key", bootDevices=[]))))
    cluster = NS(_wsdlName="ClusterComputeResource", _moId="domain-c1", name="测试集群", host=[host],
                 configurationEx=NS(vsanConfigInfo=NS(enabled=True), drsConfig=NS(enabled=True, defaultVmBehavior="fullyAutomated"),
                                    dasConfig=NS(enabled=True, admissionControlEnabled=False)))
    content = NS(rootFolder=NS(childEntity=[NS(hostFolder=NS(childEntity=[cluster]))]),
                 about=NS(apiType="VirtualCenter", instanceUuid="fake-vcenter-instance", version=version, build="24022510"),
                 extensionManager=NS(extensionList=[]))
    service = NS(RetrieveContent=named("RetrieveContent", content), _stub=NS(cookie=f'vmware_soap_session="{COOKIE}"'))
    test = NS(testId="networkhealth.clusterpartition", testName="分区检查", testHealth="green")
    detail = [NS(health="healthy", numObjects=2)] if object_health_detail is None else object_health_detail
    health = NS(overallHealth="green", timestamp=datetime.now(UTC), groups=[NS(groupTests=[test])],
                objectHealth=NS(objectHealthDetail=detail))
    mos = {
        "disk": NS(QueryDiskMappings=named("QueryDiskMappings", [NS(mapping=mapping, isAllFlash=True, isMounted=True,
                         dataEfficiencyConfig=NS(dedupEnabled=False, compressionEnabled=True))])),
        "config": NS(GetConfigInfoEx=named("GetConfigInfoEx", NS(vsanEsaEnabled=None if version.startswith("7.") else False,
                          dataEfficiencyConfig=NS(dedupEnabled=False, compressionEnabled=True), extendedConfig=NS(objectRepairTimer=75)))),
        "witness": NS(GetWitnessHosts=named("GetWitnessHosts", [])),
        "health": NS(QueryClusterHealthSummary=named("QueryClusterHealthSummary", health)),
        "sync": NS(QuerySyncingVsanObjectsSummary=named("QuerySyncingVsanObjectsSummary", PermissionError(PASSWORD) if no_sync else
                  NS(totalObjectsToSync=VmomiSupport.long(0), totalBytesToSync=0))),
        "space": NS(QuerySpaceUsage=named("QuerySpaceUsage", NS(totalCapacityB=4 * 1024**4, freeCapacityB=2 * 1024**4))),
        "estimate": NS(GetResourceCheckStatus=named("GetResourceCheckStatus", NS(status="completed",
                      result=NS(timestamp=datetime.now(UTC), status="green", dataToMove=1024, inaccessibleObjects=[],
                                nonCompliantObjects=[], postOperationCapacity=10000, postOperationUsedCapacity=2000)))),
    }
    @contextmanager
    def pbm(*_):
        def compliance(status):
            calls.append(("QueryByRollupComplianceStatus", {"status": status}))
            return [NS(key="vm-1")] if status == "nonCompliant" else []
        yield NS(QueryByRollupComplianceStatus=compliance)

    def connector(**kwargs):
        calls.append(("connect", {"host": kwargs["host"], "port": kwargs["port"], "context": kwargs["sslContext"]}))
        assert kwargs["pwd"] == PASSWORD
        return service

    def cert(address, timeout):
        assert address == "test-vcenter.invalid:8443" and timeout == 15
        return dict(sha256="sha-256-fake", sha1="sha-1-fake", read_at="2026-11-19T02:10:00+00:00")
    reader = LiveReader(Credentials("https://TEST-vcenter.invalid:8443", "admin", PASSWORD), connector=connector,
                        disconnector=lambda _si: calls.append(("disconnect", {})), vsan_factory=lambda *_a, **_kw: mos,
                        certificate_reader=cert, pbm_factory=pbm)
    return reader, calls, cluster, mos


@pytest.mark.parametrize("version", ["7.0.3", "8.0.3"])
def test_fake_sdk_vcenter_retains_scopes_exact_capacity_and_partition_fault(version):
    reader, calls, cluster, _ = fake_reader(version, with_vm=True)
    found = reader.discover()
    assert found["clusters"] == [{"id": cluster._moId, "name": cluster.name}]
    s = reader.read(cluster._moId)
    assert s.origin == "live" and s.architecture == "OSA" and s.vcenter_version == version
    assert s.drs == "fullyAutomated" and s.ha_enabled and s.ha_admission is False
    assert s.repair_delay_minutes == 75 and s.policy_noncompliant == ["vm fixture"]
    assert s.inaccessible == s.degraded == 0 and s.sync.idle and s.partitioned is False
    assert s.hosts[0].running_vms == ["vm fixture"] and s.hosts[0].vm_migration_possible is None
    assert s.hosts[0].groups[0].efficiency == "compression"
    assert s.hosts[0].disks[1].role == "capacity" and s.hosts[0].disks[0].role == "cache"
    spare = s.hosts[0].disk("naa.spare")
    assert spare.capacity == 3840755982336
    assert spare.partitions[0].number == 1 and spare.slot == "Slot 2"
    assert spare.qualification == "ineligible_partitions" and spare.eligible is False and spare.state == "healthy"
    assert "DiskHasPartitions" in spare.qualification_reason and "已有分区" in spare.qualification_reason
    assert PASSWORD not in s.model_dump_json() and COOKIE not in s.model_dump_json()
    assert s.certificate.sha256 == "sha-256-fake" and s.certificate.verified is False
    assert "pass" not in {i.grade for i in precheck(s, "host-01", "naa.old") if i.code == "DC-03"}
    assert all(kw["context"].verify_mode == ssl.CERT_NONE and kw["port"] == 8443 for name, kw in calls if name == "connect")
    assert [kw for name, kw in calls if name == "QueryClusterHealthSummary"] == [
        {"cluster": cluster, "fetchFromCache": True, "includeObjUuids": True}]
    assert len([name for name, _ in calls if name == "disconnect"]) == 2
    assert PASSWORD not in repr(reader.credentials)


def test_failed_optional_source_distinct_from_success_empty_response():
    reader, _, cluster, mos = fake_reader(no_sync=True, vxrail=True)
    s = reader.read(cluster._moId)
    assert s.vxrail and s.health_color == "green" and s.sync is None
    assert s.evidence["sync"].state == "error" and PASSWORD not in s.evidence["sync"].reason
    assert s.evidence["topology.witness"].state == "read" and s.policy_noncompliant == []
    assert "VxRail Manager" in next(row.current for row in precheck(s, "host-01", "naa.old") if row.code == "DC-02")
    mos["disk"].QueryDiskMappings = lambda **_kw: None
    s = reader.read(cluster._moId)
    assert s.evidence["host.host-01.groups"].state == "missing" and s.hosts[0].groups
    assert s.hosts[0].groups[0].all_flash is None


def read_cached_object_health(detail, version="8.0.3"):
    reader, _, cluster, _ = fake_reader(version, object_health_detail=detail)
    snapshot = reader.read(cluster._moId)
    finding = next(row for row in precheck(snapshot, "host-01", "naa.old") if row.code == "DC-08")
    return snapshot, finding


def test_object_health_replays_eight_captured_buckets():
    buckets = [
        ("healthy", 5), ("inaccessible", 0), ("reducedavailabilitywithnorebuild", 0),
        ("reducedavailabilitywithnorebuilddelaytimer", 0), ("reducedavailabilitywithactiverebuild", 0),
        ("datamove", 0), ("nonavailabilityrelatedreconfig", 0), ("nonavailabilityrelatedincompliance", 0),
    ]
    detail = [vim.host.VsanObjectHealth(health=state, numObjects=count) for state, count in buckets]
    snapshot, finding = read_cached_object_health(detail)
    assert (snapshot.inaccessible, snapshot.degraded, snapshot.degraded_ids) == (0, 0, [])
    assert finding.grade == "pass" and not finding.unavailable


def test_object_health_nonavailability_states_and_datamove_do_not_block_dc08():
    states = [
        "NonAvailabilityRelatedReconfig", "nonavailabilityrelatedincompliance",
        "nonavailabilityrelatedincompliancewithpausedrebuild", "nonavailabilityrelatedincompliancewithpolicypending",
        "nonavailabilityrelatedincompliancewithpolicypendingfailed", "nonavailabilityrelatedincompliancewithrebuild",
        "data-move",
    ]
    detail = [vim.host.VsanObjectHealth(health=state, numObjects=1) for state in states]
    snapshot, finding = read_cached_object_health(detail, "7.0.3")
    assert (snapshot.inaccessible, snapshot.degraded, snapshot.degraded_ids) == (0, 0, [])
    assert finding.grade == "pass"


def test_object_health_reduced_availability_counts_and_tracks_only_degraded_ids():
    states = [
        "reducedavailabilitywithactiverebuild", "reducedavailabilitywithnorebuild",
        "reducedavailabilitywithnorebuilddelaytimer", "reducedavailabilitywithpausedrebuild",
        "reducedavailabilitywithpolicypending", "reducedavailabilitywithpolicypendingfailed",
    ]
    degraded_ids = [f"degraded-{index}" for index in range(len(states))]
    detail = [vim.host.VsanObjectHealth(health=state, numObjects=1, objUuids=[uuid])
              for state, uuid in zip(states, degraded_ids)]
    detail.extend([
        vim.host.VsanObjectHealth(health="nonavailabilityrelatedreconfig", numObjects=1, objUuids=["reconfig"]),
        vim.host.VsanObjectHealth(health="remoteAccessible", numObjects=0),
        vim.host.VsanObjectHealth(health="VsanObjectHealthState_Unknown", numObjects=0),
    ])
    snapshot, finding = read_cached_object_health(detail)
    assert (snapshot.inaccessible, snapshot.degraded, snapshot.degraded_ids) == (0, 6, degraded_ids)
    assert finding.grade == "block" and not finding.unavailable


def test_object_health_inaccessible_is_counted_separately():
    detail = [vim.host.VsanObjectHealth(health="inaccessible", numObjects=1, objUuids=["unavailable"])]
    snapshot, finding = read_cached_object_health(detail)
    assert (snapshot.inaccessible, snapshot.degraded, snapshot.degraded_ids) == (1, 0, [])
    assert finding.grade == "block" and not finding.unavailable


@pytest.mark.parametrize("state,count", [
    ("remoteAccessible", 1), ("VsanObjectHealthState_Unknown", 1), ("futureUnknownBucket", 0), ("healthy", -1),
])
def test_object_health_unverified_rows_do_not_become_zero_counts(state, count):
    detail = [vim.host.VsanObjectHealth(health="healthy", numObjects=5),
              vim.host.VsanObjectHealth(health=state, numObjects=count)]
    snapshot, finding = read_cached_object_health(detail)
    assert (snapshot.inaccessible, snapshot.degraded, snapshot.degraded_ids) == (None, None, None)
    assert finding.grade == "block" and finding.unavailable


def test_cached_preflight_requests_two_exact_scopes_and_no_task():
    reader, calls, _, _ = fake_reader()
    estimates = reader.read_estimates("domain-c1", "host-01", ("test-vcenter.invalid:8443", "fake-vcenter-instance", "domain-c1"))
    args = [row[1] for row in calls if row[0] == "GetResourceCheckStatus"]
    assert {r["resourceCheckSpec"].maintenanceSpec.vsanMode.objectAction for r in args} == {ACCESS, FULL}
    assert all(r["resourceCheckSpec"].entities == ["node-01"] for r in args)
    assert all(item.feasible and item.free_after == 8000 and item.single_copy is None for item in estimates.values())
    expired = NS(status="completed", result=NS(timestamp=datetime.now(UTC) - timedelta(hours=1)))
    assert not reader._estimate(expired, "缓存假对象").feasible


@pytest.mark.parametrize("same_host", [True, False])
def test_esxi_supplement_uses_explicit_credentials_and_same_physical_host(same_host):
    reader, calls, cluster, _ = fake_reader()
    vc = cluster.host[0]
    direct = deepcopy(vc)
    direct._moId, direct._wsdlName = "ha-host", "HostSystem"
    if not same_host:
        direct.hardware.systemInfo.uuid = "different-host"
    direct_pw = "fake-esxi-private"
    direct.configManager.vsanSystem.QueryHostStatus = lambda: (_ for _ in ()).throw(PermissionError(direct_pw))
    vc.configManager.storageSystem.RetrieveDiskPartitionInfo = lambda **_args: None
    contents = NS(about=NS(apiType="HostAgent"), rootFolder=NS(childEntity=[NS(hostFolder=NS(childEntity=[NS(host=[direct])]))]))
    vc_connect = reader.connector
    old_cert = reader.certificate_reader
    def connect(**kwargs):
        if kwargs["host"] == "lab-esxi.invalid":
            assert kwargs["pwd"] == direct_pw
            calls.append(("connect-direct", {}))
            return NS(RetrieveContent=lambda: contents)
        return vc_connect(**kwargs)
    reader.connector = connect
    reader.certificate_reader = lambda address, timeout: {"sha256": "fake ESXi cert"} if "lab-esxi" in address else old_cert(address, timeout)
    without_approval = reader.read(cluster._moId)
    assert not any(name == "connect-direct" for name, _ in calls)
    assert without_approval.hosts[0].disk("naa.spare").partitions is None
    reader.esxi_credentials = lambda host: Credentials("lab-esxi.invalid", "fake root", direct_pw) if host.uuid == "hardware-01" else None
    s = reader.read(cluster._moId)
    assert sum(name == "connect-direct" for name, _ in calls) == 1
    assert s.hosts[0].id == "host-01" and s.hosts[0].groups[0].members == ["naa.old", "naa.peer"]
    row = s.evidence["host.host-01.esxi_supplement"]
    if same_host:
        assert row.state == "read" and s.hosts[0].disk("naa.old").partitions == []
        assert s.hosts[0].disk("naa.spare").partitions[0].kind == "vmfs" and s.hosts[0].direct_certificate.sha256
        assert s.evidence["host.host-01.direct.vsan_node"].state == "error"
    else:
        assert row.state == "error" and "UUID 不一致" in row.reason
        assert s.hosts[0].disk("naa.spare").partitions is None
    assert direct_pw not in s.model_dump_json()


def test_storage_group_conflicting_member_identity_is_visible():
    cache, lim = sdk_disk("naa.cache"), sdk_disk("naa.old")
    conflict = sdk_disk("naa.old")
    conflict.serialNumber = "different serial"
    ext = [NS(mapping=NS(ssd=cache, nonSsd=[conflict]), isAllFlash=True,
              dataEfficiencyConfig=NS(dedupEnabled=False, compressionEnabled=True))]
    disks, _ = inventory([cache, lim], [NS(ssd=cache, nonSsd=[lim])], ext, [], [], [], [], None, ())
    assert disks[1].serial == lim.serialNumber and "serial" in disks[1].conflicts


def test_guard_checks_task_metadata_and_wrong_parameters_before_dispatch():
    called = []
    class Pretender:
        @classmethod
        def _GetMethodInfo(cls, alias):
            return NS(result=vim.Task)
        def QueryDisksForVsan(self):
            called.append("actual")
    with pytest.raises(PermissionError, match="Task"):
        query(Pretender(), "QueryDisksForVsan")
    with pytest.raises(PermissionError):
        query(NS(), "PerformResourceCheck", cluster=NS())
    with pytest.raises(PermissionError):
        query(NS(), "QueryClusterHealthSummary", cluster=NS(), includeObjUuids=True, fetchFromCache=False)
    with pytest.raises(PermissionError):
        query(NS(), "QuerySpaceUsage", cluster=NS(), whatifCapacityOnly=True)
    assert called == []
    with pytest.raises(PermissionError, match="Task"):
        query(NS(QueryDisksForVsan=lambda: vim.Task("fake-task")), "QueryDisksForVsan")


@pytest.mark.parametrize("api,alias,method", [
    (vim.HostSystem, "EnterMaintenanceMode", ENTER), (vim.HostSystem, "ExitMaintenanceMode", EXIT),
    (vim.host.StorageSystem, "TurnDiskLocatorLedOn", LED_ON), (vim.host.StorageSystem, "TurnDiskLocatorLedOff", LED_OFF),
    (vim.host.VsanSystem, "RemoveDisk", REMOVE), (vim.host.StorageSystem, "RescanAllHba", RESCAN),
    (vim.host.StorageSystem, "UpdateDiskPartitions", CLEAR), (vim.cluster.VsanVcDiskManagementSystem, "InitializeDiskMappings", ADD),
    (vim.cluster.VsanVcClusterHealthSystem, "QueryClusterHealthSummary", HEALTH),
])
def test_documented_operation_names_are_sdk_metadata_only(api, alias, method):
    assert api._GetMethodInfo(alias).wsdlName == method.split(".")[-1]


@pytest.mark.parametrize("version,expected", [("7.0", True), ("7.0.2", True), ("7.0.3.02200", True),
                                             ("8.0.3", True), ("8.0.3.2", True), ("8.0.3k", True), ("6.7.0", False),
                                             ("8.0.2", False), ("9.0.0", False), ("7.0.4", False), (None, False)])
def test_version_boundary(version, expected):
    assert supported_version(version) is expected
