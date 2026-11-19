"""Batch-two regressions tied to R numbers and the real lab JSON sample."""
from copy import deepcopy
from http.cookies import SimpleCookie
import json
from pathlib import Path
import socket
from types import SimpleNamespace as N

import pytest

from vstacklens.vsan_expansion.fixtures import load_scene
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.readers.live import Credentials, LiveReader, resolve_local
from vstacklens.vsan_expansion.readers.normalize import license_info
from vstacklens.vsan_expansion.readers.powercli import SCRIPT, flatten_driver_info


def reader():
    return LiveReader(Credentials("vc.example.test", "engineer", "fixture-secret"), connector=lambda **kw: None, disconnector=lambda si: None)


def test_r01_session_only_certificate_policy_is_exact_and_unique():
    commands = [line.strip() for line in SCRIPT.splitlines() if line.strip().startswith("Set-")]
    assert commands == ["Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCEIP $false -Scope Session -Confirm:$false"]
    assert "-Scope User" not in SCRIPT and "-Scope AllUsers" not in SCRIPT
    assert SCRIPT.index(commands[0]) < SCRIPT.index("Connect-VIServer")


def test_r02_real_lab68_sample_parses_nic_and_singleton_hba():
    raw = json.loads((Path(__file__).parent / "data" / "esxcli-drivers-lab68.json").read_text(encoding="utf-8-sig"))
    rows = flatten_driver_info(raw)
    assert len(rows["nics"]) == 6
    assert rows["nics"][0]["driver"] == "ntg3 4.1.14.0"
    assert rows["nics"][0]["firmware"] == "bc 1.39 ncsi 1.5.34.0"
    assert rows["nics"][0]["model"] is None  # SDK PCI description supplies model.
    assert len(rows["hbas"]) == 1
    hba = rows["hbas"][0]
    assert hba["device"] == "vmhba0"
    assert hba["model"].startswith("LSISAS3008")
    assert hba["driver"] == "lsi_msgpt3 17.00.13.00"
    assert hba["firmware"].startswith("16.00.11.00")


def test_r02_single_object_null_and_one_failed_nic_stay_local():
    result = flatten_driver_info({"nics": [{"device": "vmnic0", "status": "error", "error": "NoPermission", "data": None},
                                         {"device": "vmnic1", "status": "ok", "data": {"DriverInfo": {"Driver": "x", "Version": "1"}}}],
                                  "hbas": {"status": "ok", "kind": "fc", "data": None}})
    assert result["nics"][0]["driver"] is None and result["nics"][0]["error"] == "NoPermission"
    assert result["nics"][1]["driver"] == "x 1"
    assert result["hbas"] == []


def test_r02_sdk_pci_description_fills_missing_esxcli_description(monkeypatch):
    raw = json.loads((Path(__file__).parent / "data" / "esxcli-drivers-lab68.json").read_text(encoding="utf-8-sig"))
    r = reader()
    r.powercli = N(run=lambda *a, **kw: raw)
    s = Snapshot()
    s.put("new.network", {"pnics": [{"device": "vmnic0", "model": "SDK PCI Broadcom NetXtreme"}]}, "HostSystem.hardware.pciDevice.deviceName")
    actual_capture = r._capture
    def selected_capture(snapshot, key, sources, callback):
        return actual_capture(snapshot, key, sources, callback) if key == "new.drivers" else None
    monkeypatch.setattr(r, "_capture", selected_capture)
    r._host(s, N(_moId="ha-host", name="esxi"), "new", Credentials("esxi", "root", "secret"), "esxi")
    assert s.get("new.drivers")["nics"][0]["model"] == "SDK PCI Broadcom NetXtreme"
    assert s.get("new.drivers")["nics"][0]["driver"] == "ntg3 4.1.14.0"


@pytest.mark.parametrize("failure", [False, True])
def test_r03_pbm_cookie_context_is_carried_and_restored(failure):
    from pyVmomi import VmomiSupport
    r = reader()
    r._si = N(_stub=N(cookie='vmware_soap_session="opaque-test-session"; Path=/; HttpOnly'))
    request = VmomiSupport.GetRequestContext()
    http = VmomiSupport.GetHttpContext()
    old_request, old_http = dict(request), dict(http)
    try:
        with r._pbm_context() as value:
            assert value == "opaque-test-session"
            assert request["vcSessionCookie"] == value
            assert http["cookies"]["vmware_soap_session"].value == value
            if failure:
                raise RuntimeError("simulated PBM error")
    except RuntimeError:
        assert failure
    assert dict(request) == old_request
    assert dict(http) == old_http


def test_r03_no_cookie_cannot_silently_create_unauthenticated_pbm():
    r = reader()
    r._si = N(_stub=N(cookie="other=value"))
    with pytest.raises(RuntimeError, match="vmware_soap_session"):
        with r._pbm_context():
            pytest.fail("must not query PBM without vCenter session")


def test_r03_cached_policy_queries_all_use_authenticated_cookie_context(monkeypatch):
    import pyVmomi
    from pyVmomi import pbm, VmomiSupport
    r = reader()
    r._si = N(_stub=N(cookie='vmware_soap_session="test-vc-session"; Path=/sdk'))
    calls, closed = [], []
    def compliance(status):
        assert VmomiSupport.GetRequestContext()["vcSessionCookie"] == "test-vc-session"
        assert VmomiSupport.GetHttpContext()["cookies"]["vmware_soap_session"].value == "test-vc-session"
        calls.append(status)
        return [N(key="vm-1")] if status == "compliant" else []
    def content():
        assert VmomiSupport.GetRequestContext()["vcSessionCookie"] == "test-vc-session"
        return N(complianceManager=N(QueryByRollupComplianceStatus=compliance))
    stub = N(cookie="", DropConnections=lambda: closed.append(True))
    monkeypatch.setattr(pyVmomi, "SoapStubAdapter", lambda **kwargs: stub)
    monkeypatch.setattr(pbm, "ServiceInstance", lambda *args: N(RetrieveContent=content))
    before = dict(VmomiSupport.GetRequestContext())
    result = r._policies(N(resourcePool=N(vm=[N(_moId="vm-1", name="vm-one")], resourcePool=[])))
    assert calls == ["compliant", "nonCompliant", "outOfDate", "notApplicable", "unknown"]
    assert result["items"] == [{"vm": "vm-one", "entity": "vm-1", "status": "compliant"}]
    assert stub.cookie == 'vmware_soap_session="test-vc-session"'
    assert closed == [True] and dict(VmomiSupport.GetRequestContext()) == before


@pytest.mark.parametrize("total,used,expected", [(0, 6, None), (0, 0, None), (None, 6, None), (4, 6, None), (10, None, None), (10, 6, 4)])
def test_r04_total_zero_is_not_invented_as_unlimited_or_negative(total, used, expected):
    row = license_info(N(name="vSphere Enterprise Plus", editionKey="esx.enterprisePlus", licenseKey="test-key", costUnit="cpuPackage", total=total, used=used, properties=[]))
    assert row["total"] == total and row["used"] == used
    assert row["remaining"] == expected
    assert row["remaining"] is None or row["remaining"] >= 0
    assert row["capacity_known"] is (expected is not None)
    assert row["unlimited"] is None


def test_r05_existing_license_assignments_are_entity_bound():
    esxi = N(name="VMware vSphere Enterprise Plus", editionKey="esx.enterprisePlus", licenseKey="test-esxi", costUnit="cpuPackage", total=10, used=6,
             properties=[N(key="ProductVersion", value="8.0"), N(key="features", value={"vds": True})])
    vsan = N(name="VMware vSAN Enterprise", editionKey="vsan.enterprise", licenseKey="test-vsan", costUnit="cpuPackage", total=10, used=6, properties=[])
    queried = []
    def assignments(entityId):
        queried.append(entityId)
        return [N(entityId=entityId, assignedLicense=vsan if entityId == "cluster-1" else esxi)]
    r = reader()
    r._content = N(licenseManager=N(licenses=[esxi, vsan], licenseAssignmentManager=N(QueryAssignedLicenses=assignments)))
    s = Snapshot()
    r._licenses(s, N(_moId="cluster-1", host=[N(_moId="host-1", name="esxi01"), N(_moId="host-2", name="esxi02")]))
    assert queried == ["host-1", "host-2", "cluster-1"]
    stock = next(row for row in s.get("vc.licenses") if row["product"] == "esxi")
    assert stock["existing_host_ids"] == ["host-1", "host-2"]
    assert stock["in_use_by"] == ["esxi01", "esxi02"]
    assert stock["features"] == {"vds": True}
    assert s.get("host.host-1.esxi_license")["edition"] == "esx.enterprisePlus"
    assert "test-esxi" not in json.dumps(s.to_dict())


@pytest.mark.parametrize("dedup,compression,expected", [(False, None, "none"), (None, False, "none"), (False, False, "none"), (False, True, "compression"), (True, True, "dedup_compression"), (None, None, None)])
def test_r06_unset_compression_with_false_dedup_is_disabled(monkeypatch, dedup, compression, expected):
    r = reader()
    r._inventory = []
    r._content = N(extensionManager=N(extensionList=[]))
    monkeypatch.setattr(r, "_datacenter", lambda target: N(name="DC", _moId="dc"))
    target = N(_moId="cluster", name="cluster", host=[], summary=N(currentEVCModeKey=""), configurationEx=N(vsanConfigInfo=N(enabled=True, defaultConfig=N(autoClaimStorage=False))), configIssue=[], triggeredAlarmState=[])
    mos = {"vsan-cluster-config-system": N(GetConfigInfoEx=lambda **kw: {"dataEfficiencyConfig": {"dedupEnabled": dedup, "compressionEnabled": compression}, "dataEncryptionConfig": {"encryptionEnabled": False}, "vsanEsaEnabled": False}),
           "vsan-stretched-cluster-system": N(GetWitnessHosts=lambda **kw: [])}
    s = load_scene("standard")
    r._cluster(s, target, [], mos)
    assert s.get("cluster.settings")["data_efficiency"] == expected


def disk_host(partition_types):
    disk = N(canonicalName="naa.test", devicePath="/vmfs/devices/disks/naa.test", vendor="v", model="disk", serialNumber="s", capacity=N(block=10, blockSize=512), ssd=True, localDisk=True)
    info = N(deviceName=disk.devicePath, spec=N(partition=[N(type=t) for t in partition_types]))
    return N(config=N(storageDevice=N(scsiLun=[disk]), vsanHostConfig=N(storageInfo=N(diskMapping=[]))),
             configManager=N(vsanSystem=N(QueryDisksForVsan=lambda: [N(disk=disk, state="ineligible" if partition_types else "eligible")]),
                             storageSystem=N(RetrieveDiskPartitionInfo=lambda **kw: [info], fileSystemVolumeInfo=N(mountInfo=[]))))


@pytest.mark.parametrize("types,expected", [(["vmfs"], False), (["systemPartition", "vmfs"], True), (["vmfs-l"], True), (["linuxNative"], None), ([], False)])
def test_r07_system_partitions_are_protected_and_plain_vmfs_is_clearable(types, expected):
    row = reader()._disks(disk_host(types))[0]
    assert row["boot"] is expected
    assert row["boot_evidence"]["partition_types"] == [v.lower() for v in types]
    assert row["boot_evidence"]["reason"]


def test_r07_current_boot_device_exact_id_overrides_vmfs_only():
    info = {"currentBootDeviceKey": "naa.test", "bootDevices": [{"key": "naa.test", "description": "current device"}]}
    row = reader()._disks(disk_host(["vmfs"]), info)[0]
    assert row["boot"] is True and row["eligible"] is False


def test_r07_boot_descriptor_does_not_match_partial_device_name():
    info = {"currentBootDeviceKey": "naa.test-other", "bootDevices": [{"key": "naa.test-other", "description": "other device"}]}
    row = reader()._disks(disk_host(["linuxNative"]), info)[0]
    assert row["boot"] is None


def test_r10_dns_failure_is_a_result_not_a_failed_read(monkeypatch):
    def fail(*a, **kw):
        raise socket.gaierror("No such host is known")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket, "gethostbyaddr", fail)
    s = Snapshot()
    r = reader()
    r._capture(s, "new.dns_resolution", ["本机解析"], lambda: resolve_local("anonymous", "192.0.2.14"))
    assert s.known("new.dns_resolution")
    assert s.get("new.dns_resolution")["consistent"] is False
    assert "本机无法解析" in s.get("new.dns_resolution")["message"]
    assert len(s.get("new.dns_resolution")["errors"]) == 2


def test_r11_reconnect_preserves_cluster_observations_and_changes_only_new_host(monkeypatch):
    import vstacklens.vsan_expansion.readers.live as module
    r = reader()
    before = load_scene("standard")
    old_cluster = deepcopy({k: v for k, v in before.reads.items() if k.startswith(("cluster.", "host."))})
    calls, closed = [], []
    vc_service, host_service = object(), object()
    content = N()
    native = N(name="esxi-new", config=N(network=N(dnsConfig=N(hostName="new", domainName="example.test"))))
    def connect(address, username, password):
        calls.append((address, r.timeout))
        return (vc_service if len(calls) == 1 else host_service, content)
    monkeypatch.setattr(r, "_connect", connect)
    monkeypatch.setattr(r, "_objects", lambda c, types: [native])
    monkeypatch.setattr(r, "_discover_connected", lambda s: pytest.fail("must not rediscover vCenter inventory"))
    monkeypatch.setattr(r, "_cluster", lambda *a: pytest.fail("must not re-read cluster"))
    def host_read(s, host, prefix, credentials, name):
        assert prefix == "new"
        s.put("new.identity", {"name": "esxi-new", "version": "8.0.3"}, "fake candidate read")
    monkeypatch.setattr(r, "_host", host_read)
    monkeypatch.setattr(r, "_ownership_single", lambda *a: {"owner": "none", "location": "standalone"})
    monkeypatch.setattr(r, "_evc", lambda *a: {"evc_compatible": None})
    monkeypatch.setattr(module, "resolve_local", lambda *a: {"source": "本机解析", "consistent": False})
    r.disconnector = closed.append
    result = r.read_new_host(before, "192.0.2.15", "private-root-secret", timeout=60)
    assert calls == [("vc.example.test", 60), ("192.0.2.15", 60)]
    assert closed == [host_service, vc_service] and r.timeout == 15
    assert {k: v for k, v in result.reads.items() if k.startswith(("cluster.", "host."))} == old_cluster
    assert result.get("new.identity")["name"] == "esxi-new"
    assert "new.disks" not in result.reads  # old candidate evidence was removed.
    assert before.get("new.identity")["name"] != "esxi-new"
    assert "private-root-secret" not in json.dumps(result.to_dict())


def test_r11_find_by_uuid_reads_only_candidate_placement():
    r = reader()
    calls = []
    r._content = N(searchIndex=N(FindByUuid=lambda **kw: calls.append(kw)))
    native = N(hardware=N(systemInfo=N(uuid="uuid-new")), summary=N(managementServerIp=""), vm=[])
    result = r._ownership_single(native, load_scene("standard"))
    assert calls == [{"uuid": "uuid-new", "vmSearch": False}]
    assert result["owner"] == "none"


def test_shared_probe_uses_one_vmk_with_both_services_and_only_one_ping():
    r = reader()
    s = load_scene("standard")
    calls = []
    r.powercli = N(run=lambda *args, **kw: (calls.append((args, kw)) or [{"Received": 0}]))
    with pytest.raises(ValueError, match="找不到"):
        r.probe(s, "shared", "198.18.30.14")
    shared = next(v for v in s.get("host.host-11.network")["vmks"] if "vsan" in v["roles"])
    shared["roles"] = ["vsan", "vmotion"]
    result = r.probe(s, "shared", "198.18.30.14")
    assert result["roles"] == ["vmotion", "vsan"] and result["packets"] == 3
    assert result["source_vmk"] == shared["device"] and len(calls) == 1


def test_n01_new_host_current_license_is_queried_by_its_exact_entity():
    from vstacklens.vsan_expansion.readers.normalize import license_info
    raw = N(name="vSphere 8 Enterprise", editionKey="esx.enterprise.cpuPackage", licenseKey="test-no-real-key", costUnit="cpuPackage", total=0, used=8,
            properties=[N(key="ProductVersion", value="8.0")])
    row = license_info(raw)
    queried = []
    def assigned(entityId):
        queried.append(entityId)
        return [N(entityId=entityId, assignedLicense=raw)]
    r = reader()
    r._content = N(licenseManager=N(licenseAssignmentManager=N(QueryAssignedLicenses=assigned)))
    s = Snapshot()
    s.put("vc.licenses", [row], "fake inventory")
    s.put("new.ownership", {"owner": "this", "inventory_host_id": "host-224"}, "fake exact owner")
    r._new_license(s)
    assert queried == ["host-224"]
    assert s.get("new.esxi_license")["entity_id"] == "host-224"
    assert s.get("new.ownership")["esxi_license_id"] == row["id"]
    assert "test-no-real-key" not in json.dumps(s.to_dict())


def test_n01_unassigned_or_other_entity_does_not_invent_assignment():
    r = reader()
    r._content = N(licenseManager=N(licenseAssignmentManager=N(QueryAssignedLicenses=lambda **kw: [N(entityId="host-other", assignedLicense=N(name="vSphere", editionKey="other", properties=[]))])))
    s = Snapshot()
    s.put("new.ownership", {"owner": "this", "inventory_host_id": "host-224"}, "fake exact owner")
    r._new_license(s)
    assert s.get("new.esxi_license")["assigned"] is False
    assert not s.get("new.ownership").get("esxi_license_id")


def test_l01_boot_query_unavailable_uses_only_fixed_readonly_device_list():
    r = reader()
    calls = []
    r.powercli = N(run=lambda *args, **kw: (calls.append((args, kw)) or [{"Device": "naa.test", "IsBootDevice": "true"}]))
    host = N(_moId="ha-host", configManager=N())
    result = r._boot_info(host, Credentials("esxi", "root", "fake"), "esxi")
    assert calls[0][0][-1] == "boot_devices"
    assert "QueryBootDevices" in result["primary_error"]
    assert result["esxcli_devices"][0]["IsBootDevice"] == "true"
    assert "storage.core.device.list" in result["source"]


@pytest.mark.parametrize("flag,expected", [(True, True), ("true", True), (False, False), ("false", False), ("unknown", None), (None, None)])
def test_l01_fallback_uses_explicit_boot_flag_and_keeps_unknown(flag, expected):
    info = {"esxcli_devices": [{"DevfsPath": "/vmfs/devices/disks/naa.test", "IsBootDevice": flag}]}
    row = reader()._disks(disk_host(["linuxNative"]), info)[0]
    assert row["boot"] is expected
    assert row["boot_evidence"]["esxcli_boot_flag"] is expected


def test_l01_fallback_does_not_override_system_partition_protection_or_use_other_disk_flag():
    info = {"esxcli_devices": [{"Device": "naa.test", "IsBootDevice": False}]}
    assert reader()._disks(disk_host(["systemPartition"]), info)[0]["boot"] is True
    other = {"esxcli_devices": [{"Device": "naa.test-suffix", "IsBootDevice": False}]}
    assert reader()._disks(disk_host(["linuxNative"]), other)[0]["boot"] is None


def prepared_final_ping_snapshot():
    from vstacklens.vsan_expansion.fixtures import example_plan
    s = load_scene("standard")
    p = example_plan(s)
    s.get("new.network")["vmks"] += [{**deepcopy(v), "device": f"vmk{40 + i}"} for i, v in enumerate(p["network"]["vmks"].values())]
    return s, p


def test_w09_final_pings_use_actual_new_vmk_df_payload_three_packets_and_no_unneeded_small():
    r = reader()
    s, p = prepared_final_ping_snapshot()
    calls = []
    r.powercli = N(run=lambda *args, **kw: (calls.append((args, kw)) or [{"Summary": {"PacketsReceived": 3}}]))
    rows = r.final_pings(s, p, "memory-only-new-password")
    assert len(rows) == 6 and len(calls) == 6
    assert all(row["large_ping"] is True and row["small_ping"] is None for row in rows)
    assert all(call[0][0] == s.origin["new_host"] and call[0][-1] == "ping_large" for call in calls)
    assert all(call[1]["size"] == 8972 and call[1]["vmk"] in ("vmk40", "vmk41") for call in calls)
    assert all(row["packets"] == 3 for row in rows)
    assert "df=$true; size=[int]$request.size" in SCRIPT


def test_w09_large_packet_loss_is_failure_and_only_failed_target_gets_small_ping():
    r = reader()
    s, p = prepared_final_ping_snapshot()
    calls = []
    bad_ip = "198.18.20.11"
    def ping(*args, **kw):
        calls.append((args, kw))
        return [{"Received": 1 if args[-1] == "ping_large" and kw["ip"] == bad_ip else 3}]
    r.powercli = N(run=ping)
    rows = r.final_pings(s, p, "memory-only-new-password")
    failed = [row for row in rows if row["large_ping"] is not True]
    assert len(failed) == 1 and failed[0]["target_ip"] == bad_ip
    assert failed[0]["large_received"] == 1 and failed[0]["small_ping"] is True
    assert len([call for call in calls if call[0][-1] == "ping"]) == 1


def test_w09_missing_actual_source_does_not_use_plan_key_as_vmk_name():
    r = reader()
    s = load_scene("standard")
    from vstacklens.vsan_expansion.fixtures import example_plan
    r.powercli = N(run=lambda *a, **kw: pytest.fail("missing actual vmk must not send"))
    rows = r.final_pings(s, example_plan(s), "memory-only-new-password")
    assert len(rows) == 6 and all(row["large_ping"] is None and row["errors"] for row in rows)


def test_w09_unreadable_packet_result_is_unknown_not_success():
    r = reader()
    s, p = prepared_final_ping_snapshot()
    r.powercli = N(run=lambda *a, **kw: [{"unrecognized": "memory-only-new-password"}])
    rows = r.final_pings(s, p, "memory-only-new-password")
    assert all(row["large_ping"] is None and row["small_ping"] is None for row in rows)
    assert "memory-only-new-password" not in json.dumps(rows)
