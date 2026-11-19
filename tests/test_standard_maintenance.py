"""Maintenance checks use recorded or synthetic responses only in tests."""
import base64
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace as NS
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest
from pyVmomi import vim
from pyVmomi.VmomiSupport import long as sdk_long

from vstacklens.application.home_facts import attention_facts
from vstacklens.collection import maintenance_sdk as sdk, vcenter_appliance as appliance
from vstacklens.collection import standard_network, vsan_standard_health
from vstacklens.collection.collection_metrics import CollectionMetrics
from vstacklens.collection.dvs_checks import distributed_switch_checks
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
from vstacklens.core.context import RunContext
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.reports.category_mapping import RULE_TO_CATEGORY, map_findings_to_categories
from vstacklens.reports.customer_view import build_problem_display
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator


NOW = datetime(2026, 11, 8, 12, tzinfo=UTC)
RULEPACK = Path(__file__).resolve().parents[1] / "rulepacks" / "builtin-vsphere-v1"


@pytest.fixture(scope="module")
def definitions():
    validator = SchemaValidator()
    return {rule["rule_id"]: validator.validate_rule(rule) for rule in RulePackLoader().load_raw(RULEPACK)}


@pytest.fixture
def execute(tmp_path, definitions):
    run = RunContext("run", "customer", "site", "vc", tmp_path / "data.db")

    def check(rule_id, **properties):
        rule = definitions["VSL-" + rule_id]
        asset = {"object_type": rule.object_type, "object_key": "object-1", "object_name": "测试对象", "properties": properties}
        inventory = InventoryNormalizer().normalize({"objects": [asset]})
        result, = RuleExecutor().execute(run, inventory, [rule])
        return result

    return check


@pytest.mark.parametrize("seconds, status, grade", [(None, "unavailable", None), (4.99, "passed", None),
                                                     (5, "failed", "P3"), (60, "failed", "P2")])
def test_clock_rule_boundaries(execute, seconds, status, grade):
    result = execute("HOST-028", host_clock_offset_seconds=seconds)
    assert (result["result_status"], result["risk_level"]) == (status, grade)


def test_clock_uses_reference_and_subtracts_round_trip_uncertainty(monkeypatch):
    ticks = iter((100.0, 100.4, 110.0, 110.2))
    monkeypatch.setattr(sdk, "monotonic", lambda: next(ticks))
    reference = sdk.sample_clock(lambda: NOW)
    host = NS(configManager=NS(dateTimeSystem=NS(QueryDateTime=lambda: NOW + timedelta(seconds=16))))
    assert sdk.host_clock_offset(host, reference) == pytest.approx(5.8)
    assert sdk.host_clock_offset(host, None) is None


def test_ntp_stopped_is_p3_and_unread_service_is_not_pass(execute):
    stopped = sdk.host_time_dns(NS(
        service=NS(service=[NS(key="ntpd", running=False)]),
        network=NS(dnsConfig=NS(dhcp=False, address=[])),
    ))
    assert stopped == {"ntp_service_running": False, "host_dns_server_count": 0}
    result = execute("HOST-003", connection_state="connected", ntp_server_count=2, **stopped)
    assert (result["result_status"], result["risk_level"]) == ("failed", "P3")
    assert "NTP 服务未运行" in result["evidence"]["evidence_summary_zh"]
    assert execute("HOST-003", connection_state="connected", ntp_server_count=2)["result_status"] == "unavailable"
    assert sdk.host_time_dns(NS(network=NS(dnsConfig=NS(dhcp=True, address=[]))))["host_dns_server_count"] is None


def test_hardware_partial_retains_known_red_and_yellow(execute):
    health = NS(systemHealthInfo=NS(numericSensorInfo=[NS(healthState=NS(key="green"))]),
                hardwareStatusInfo=NS(cpuStatusInfo=[NS(name="CPU 1", status=NS(key="red"))],
                                      memoryStatusInfo=[NS(name="DIMM 3", status=NS(key="yellow"))]))
    rows = sdk.hardware_health(health, lambda item: item.healthState.key).issues
    assert [(item["component"], item["status"]) for item in rows] == [("DIMM 3", "yellow"), ("CPU 1", "red")]
    result = execute("HOST-024", host_hardware_health_issue_count=2, host_hardware_health_red_count=1,
                     host_hardware_health_issues=rows, hardware_health_collector_source="host.runtime.healthSystemRuntime.hardwareStatusInfo")
    assert result["risk_level"] == "P2"
    assert result["evidence"]["observed_detail"]["maintenance_rows"][0][:2] == ["内存", "DIMM 3"]
    health.hardwareStatusInfo.cpuStatusInfo[0].status.key = "green"
    health.hardwareStatusInfo.memoryStatusInfo[0].status.key = "green"
    health.hardwareStatusInfo.storageStatusInfo = []
    observed = sdk.hardware_health(health, lambda item: item.healthState.key)
    assert observed.issues == [] and observed.storage_unreported
    result = execute("HOST-024", host_hardware_health_issue_count=0, host_hardware_health_red_count=0,
                     host_hardware_health_issues=[], host_hardware_storage_unreported=True,
                     hardware_health_collector_source="host.runtime.healthSystemRuntime.hardwareStatusInfo")
    assert result["result_status"] == "passed"
    assert "主机未上报存储控制器状态" in result["evidence"]["fault_detail"]
    assert sdk.hardware_health(NS(), lambda item: None).issues is None


def test_switch_redundancy_groups_management_vsan_iscsi_and_nfs(execute):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    devices = ("vmk0", "vmk1", "vmk2", "vmk3")
    groups = [NS(spec=NS(name=device, vswitchName="vSwitch0")) for device in devices]
    vnics = [NS(device=device, key=f"key-{device}", spec=NS(portgroup=device)) for device in devices]
    network = NS(vnic=vnics, portgroup=groups, vswitch=[NS(name="vSwitch0", pnic=["vmnic0"]),
                                                       NS(name="vSwitch-unused", pnic=[])])
    services = [NS(nicType="management", selectedVnic=["management.key-vmk0"]),
                NS(nicType="vsan", selectedVnic=["vsan.key-vmk1"])]
    config = NS(network=network, virtualNicManagerInfo=NS(netConfig=services),
                storageDevice=NS(hostBusAdapter=[vim.host.InternetScsiHba(device="vmhba64", networkBindingSupport="optional")]))
    calls = []

    def query(*, iScsiHbaName):
        calls.append(iScsiHbaName)
        return [NS(vnicDevice="vmk2")]

    host = NS(configManager=NS(iscsiManager=NS(QueryBoundVnics=query)))
    nfs_mounts = [(NS(vmknicName="{192.0.2.20:vmk3}"), None)]
    collect = lambda: standard_network.service_uplink_checks(host, config, nfs_mounts,
                                                             collector._physical_nic_switch_bindings(network))
    result = execute("NET-016", **collect())
    assert calls == ["vmhba64"]
    assert result["risk_level"] == "P2"
    assert result["evidence"]["observed_detail"]["maintenance_rows"] == [
        ["vSwitch0", "只有 1 条上联（vmnic0），承载管理网络、vSAN 流量、存储流量", "P2"],
    ]
    services.pop()
    config.storageDevice.hostBusAdapter.clear()
    nfs_mounts.clear()
    assert execute("NET-016", **collect())["risk_level"] == "P3"
    services.clear()
    assert execute("NET-016", **collect())["result_status"] == "passed"


def test_nfs_uses_explicit_default_stack_route_and_not_a_guessed_adapter(execute):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    vnic = NS(device="vmk1", spec=NS(distributedVirtualPort=NS(switchUuid="dvs-1")))
    switch = NS(dvsName="存储交换机", dvsUuid="dvs-1", pnic=[])
    route = NS(network="192.0.2.0", prefixLength=24, deviceName="vmk1")
    network = NS(vnic=[vnic], proxySwitch=[switch], routeTableInfo=NS(ipRoute=[route]))
    config = NS(network=network, virtualNicManagerInfo=NS(netConfig=[]))
    host = NS(_moId="host-1")
    store = NS(summary=NS(type="NFS"), host=[NS(key=host, mountInfo=NS(vmknicName="None"))],
               info=NS(nas=NS(remoteHost="192.0.2.20")))
    collect = lambda: standard_network.service_uplink_checks(
        host, config, standard_network.nfs_mounts_by_host([store])["host-1"], collector._physical_nic_switch_bindings(network)
    )
    assert execute("NET-016", **collect())["risk_level"] == "P2"
    network.routeTableInfo.ipRoute.append(NS(network="192.0.2.0", prefixLength=24, deviceName="vmk2"))
    assert execute("NET-016", **collect())["result_status"] == "unavailable"


def test_vmkernel_compares_only_equivalent_networks_within_a_cluster(execute):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")

    def host(key, mtu, vlan, uplink, role):
        vnic = NS(device="vmk1", spec=NS(portgroup="存储网络", mtu=mtu))
        management = NS(device="vmk0", spec=NS(portgroup="管理网络", mtu=1500))
        group = NS(spec=NS(name="存储网络", vswitchName="vSwitch1", vlanId=vlan), computedPolicy=NS(
            nicTeaming=NS(nicOrder=NS(activeNic=[uplink], standbyNic=[]))))
        mgmt_group = NS(spec=NS(name="管理网络", vswitchName="vSwitch0", vlanId=0))
        network = NS(vnic=[vnic, management], portgroup=[group, mgmt_group],
                     vswitch=[NS(name="vSwitch1", pnic=[uplink]), NS(name="vSwitch0", pnic=["vmnic0"])])
        config = NS(network=network, virtualNicManagerInfo=NS(netConfig=[NS(nicType=role, selectedVnic=["vmk1"])]))
        return NS(_moId=key, name=key, config=config, runtime=NS(connectionState="connected"))

    first, second = host("主机甲", 9000, 10, "vmnic1", "vsan"), host("主机乙", 1500, 20, "vmnic2", "vsan")
    def collect(clusters):
        return standard_network.vmkernel_consistency(clusters, {}, collector._effective_standard_nic_order,
                                                     collector._effective_distributed_uplink_order,
                                                     collector._physical_nic_switch_bindings)

    fields = collect([NS(host=[first, second])])["主机甲"]
    result = execute("NET-004", connection_state="connected", **fields)
    assert result["risk_level"] == "P2"
    assert fields["vmkernel_consistency_issue_count"] == 3
    rows = result["evidence"]["observed_detail"]["maintenance_rows"]
    assert {row[1] for row in rows} == {"MTU", "VLAN 编号", "网卡绑定"}
    assert "9000 字节" in rows[0][2] and "1500 字节" in rows[0][2]
    first.config.virtualNicManagerInfo.netConfig[0].nicType = "vmotion"
    second.config.virtualNicManagerInfo.netConfig[0].nicType = "vmotion"
    assert execute("NET-004", connection_state="connected", **collect([NS(host=[first, second])])["主机甲"])["risk_level"] == "P3"
    assert collect([NS(host=[first]), NS(host=[second])]) == {}
    second = host("主机乙", 9000, 10, "vmnic1", "vmotion")
    assert execute("NET-004", connection_state="connected", **collect([NS(host=[first, second])])["主机甲"])["result_status"] == "passed"


@pytest.mark.parametrize("remaining,grade", [(0, "P2"), (1, "P2"), (2, "P3")])
def test_current_uplink_disconnect_uses_remaining_operational_links(execute, remaining, grade):
    down = {"device": "vmnic0", "is_uplink": True, "is_in_use": True, "link_state": "down", "actual_speed_mb": None}
    remaining_links = [{"device": f"vmnic{i+1}", "is_uplink": True, "is_in_use": True, "link_state": "up", "actual_speed_mb": 10000}
                       for i in range(remaining)]
    unused = {**down, "device": "vmnic7", "is_uplink": False, "is_in_use": False}
    bindings = {item["device"]: [{"type": "standard", "name": "交换机"}] for item in [down, *remaining_links]}
    issues = standard_network.uplink_link_health([down, unused, *remaining_links], bindings)
    result = execute("HOST-019", physical_nic_link_issue_count=len(issues), physical_nic_uplink_down=issues,
                     physical_nic_link_p2=any(issue["redundancy_lost"] for issue in issues))
    assert len(issues) == 1 and result["risk_level"] == grade
    assert f"剩余 {remaining} 条可用上联" in result["evidence"]["observed_detail"]["maintenance_rows"][0][2]


def test_vsan_standard_grades_match_all_deep_kb_health_aliases(execute):
    import yaml

    policy = yaml.safe_load((RULEPACK.parent / "deep-kb-v0" / "rules" / "vsan.yaml").read_text(encoding="utf-8"))
    rows = [row for row in policy if row["id"] in {f"KB-VSAN-{i:03}" for i in range(12, 22)}]
    assert len(rows) == 10
    for row in rows:
        for color in ("red", "yellow"):
            expected = next(level["level"] for level in row["levels"] if f'"{color}"' in level["when"])
            for alias in row["match"]["health_checks"]:
                test = NS(testName=alias.upper(), testHealth=color)
                if alias.startswith("com.vmware"):
                    test = NS(testId=alias, testName="本地化名称", testHealth=color)
                checks = vsan_standard_health.read_checks(NS(groups=[NS(groupTests=[test])]))
                health = vsan_standard_health.summarize_checks([{"standard_health_checks": checks}])
                result = execute("DS-020", datastore_is_vsan=True, vsan_api_status="method_not_found",
                                 vsan_issue_count=health["issue_count"], vsan_standard_health=health)
                assert result["risk_level"] == expected
                mapping = map_findings_to_categories([result])
                assert mapping.categories[0]["risk_level"] == expected
                assert result["evidence"]["observed_detail"]["maintenance_rows"][0][2] == expected


def test_vsan_unknown_health_checks_keep_native_state_without_assigning_a_grade(execute):
    native = NS(groups=[NS(groupTests=[NS(testName="未分类检查", testHealth="red")])])
    health = vsan_standard_health.summarize_checks([{"standard_health_checks": vsan_standard_health.read_checks(native)}])
    assert health["issue_count"] is None and health["ungraded_abnormal_count"] == 1
    assert execute("DS-020", datastore_is_vsan=True, vsan_api_status="collected", vsan_issue_count=None,
                   vsan_standard_health=health)["result_status"] == "unavailable"


@pytest.mark.parametrize("states,expected", [(("dead", "disabled"), "P1"), (("dead", "standby"), "P2"),
                                            (("dead", "unknown"), "P2")])
def test_storage_path_loss_requires_all_paths_known_unusable(execute, states, expected):
    lun = NS(id="naa.1", path=[NS(adapter="vmhba1", state=state) for state in states])
    observation = PyVmomiCollector._storage_lun_paths(lun)
    failed = observation["issues"]
    all_down = any(row["all_paths_down"] for row in failed)
    result = execute("HOST-020", storage_path_dead_count=len(failed), host_storage_paths_all_down=all_down,
                     affected_storage_paths=failed)
    assert result["risk_level"] == expected
    assert execute("DS-007", datastore_multipath_applicable=True, datastore_multipath_issue_count=len(failed),
                   datastore_path_issue_detail=failed, datastore_paths_all_down=all_down)["risk_level"] == expected


def test_datastore_path_loss_joins_the_extent_to_the_exact_lun():
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    good = NS(id="lun-guid", lun="scsi-lun-key", path=[NS(state="active")])
    unrelated = NS(id="naa.10", path=[NS(state="dead")])
    storage = NS(multipathInfo=NS(lun=[unrelated, good]), scsiLun=[NS(key="scsi-lun-key", canonicalName="naa.1")])
    host = NS(_moId="host-1", name="主机甲", config=NS(storageDevice=storage))
    datastore = NS(info=NS(vmfs=NS(extent=[NS(diskName="naa.1")])), host=[NS(key=host)])
    assert collector._datastore_path_state_counts(datastore) == {
        "active_count": 1, "total_count": 1, "issue_count": 0, "issue_detail": [], "all_paths_down": False,
    }


@pytest.mark.parametrize("days,expected", [(31, None), (30, "P2"), (0, "P2"), (-1, "P1")])
def test_bound_license_uses_same_thirty_day_boundary(execute, days, expected):
    from test_license_assignment_final import assignment, content, license
    from vstacklens.collection.license_state import fields, query_entity_license

    for host, kind, product in ((True, "HostSystem", "VMware ESX Server"), (False, "vCenter", "VMware VirtualCenter Server")):
        info = license(NOW + timedelta(days=days), product=product)
        source = content([assignment(info, "object-1")])
        state = query_entity_license(source, "object-1", kind, "vc-A", now=NOW)
        result = execute("HOST-023" if host else "VC-006", connection_state="connected", **fields(state, host=host))
        assert result["result_status"] == ("failed" if expected else "passed")
        assert result["risk_level"] == expected


def test_ha_uses_runtime_heartbeats_and_exempts_vsan_only(execute):
    calls = []
    ds = NS(_moId="ds-1", name="共享存储")
    def read():
        calls.append(True)
        return NS(heartbeatDatastoreInfo=[NS(datastore=ds), NS(datastore=ds)])
    cluster = NS(RetrieveDasAdvancedRuntimeInfo=read)
    das = NS(enabled=True, vmComponentProtecting="disabled", heartbeatDatastore=[ds, NS(_moId="ds-2")])
    only_vsan = sdk.ha_storage_checks(cluster, das, {"vsan"}, read_heartbeat=True)
    assert not calls and only_vsan["ha_heartbeat_applicable"] is False
    assert execute("CL-017", **only_vsan)["result_status"] == "not_applicable"
    mixed = sdk.ha_storage_checks(cluster, das, {"vsan", "nfs"}, read_heartbeat=True)
    assert len(calls) == 1 and mixed["ha_heartbeat_observed_count"] == 1
    assert execute("CL-017", **mixed)["risk_level"] == "P3"
    assert execute("CL-019", **mixed)["risk_level"] == "P3"


def test_recent_restart_requires_positive_evidence_and_no_user_task(execute):
    host = vim.HostSystem("host-1")
    fixture = NS(_moId=host._moId, runtime=NS(connectionState="connected", bootTime=NOW - timedelta(minutes=5)))
    event = vim.event.HostShutdownEvent(createdTime=NOW - timedelta(minutes=8), reason="PSOD",
                                       host=vim.event.HostEventArgument(host=host))
    lookup = NS(eventManager=NS(QueryEvents=lambda **kwargs: [event]))
    old_event = vim.event.HostShutdownEvent(createdTime=NOW - timedelta(days=2), reason="PSOD",
                                           host=vim.event.HostEventArgument(host=host))
    observe = lambda: sdk.recent_restart_evidence(lookup, [fixture], vim, NOW)["host-1"]
    assert execute("HOST-030", **observe())["risk_level"] == "P3"
    lookup.eventManager.QueryEvents = lambda **kwargs: [old_event, event, event]
    assert execute("HOST-030", **observe())["risk_level"] == "P2"
    event.userName = "example"
    assert execute("HOST-030", **observe())["risk_level"] == "P3"
    lookup.eventManager.QueryEvents = lambda **kwargs: []
    result = execute("HOST-030", **observe())
    assert result["result_status"] == "passed"
    assert "近 7 天有重启，未能确认是否人工操作，不计为问题" in result["evidence"]["fault_detail"]


def test_guest_disk_missing_and_small_disk_rules(execute):
    guest = NS(toolsRunningStatus="guestToolsRunning", disk=[
        NS(diskPath="/小", capacity=sdk.GB, freeSpace=0),
        NS(diskPath="/var", capacity=sdk_long(10 * sdk.GB), freeSpace=sdk_long(0.4 * sdk.GB)),
        NS(diskPath="/无法读取", capacity=10 * sdk.GB),
    ])
    fields = sdk.guest_disk_space(guest, "poweredOn", False, False, True)
    assert fields["guest_disk_min_free_percent"] < 5
    assert execute("VM-025", **fields)["risk_level"] == "P2"
    assert sdk.guest_disk_space(guest, "poweredOn", False, True, True)["guest_disk_applicable"] is False
    guest.toolsRunningStatus = "guestToolsNotRunning"
    assert sdk.guest_disk_space(guest, "poweredOn", False, False, True)["guest_disk_min_free_percent"] is None


def test_backup_distinguishes_empty_plan_from_denied_and_old_success(execute):
    assert appliance.backup_check(lambda path: None, NOW)["vc_backup_state"] is None
    empty = appliance.backup_check(lambda path: {}, NOW)
    assert execute("VC-017", **empty)["risk_level"] == "P3"
    responses = {
        appliance.BACKUP_SCHEDULES: {"daily": {"enable": True, "recurrence_info": {"days": ["MONDAY"]}}},
        appliance.BACKUP_JOBS: {"one": {"end_time": (NOW - timedelta(days=8)).isoformat(), "status": "SUCCEEDED"}},
    }
    overdue = appliance.backup_check(responses.get, NOW)
    assert overdue["vc_backup_state"] == "overdue" and execute("VC-017", **overdue)["risk_level"] == "P2"
    responses[appliance.BACKUP_JOBS]["new"] = {"end_time": NOW.isoformat(), "status": "FAILED"}
    assert appliance.backup_check(responses.get, NOW)["vc_backup_state"] == "failed"


def test_appliance_partitions_pair_units_and_keep_incomplete_read_unknown(execute):
    metrics = [{"id": "storage." + key + ".filesystem.log", "units": "com.vmware.applmgmt.mon.unit.gb", "instance": "/storage/log"}
               for key in ("totalsize", "used")]
    results = [{"name": metric["id"], "end_time": NOW.isoformat(), "data": [value]}
               for metric, value in zip(metrics, ("10", "9"), strict=True)]
    def read(path):
        if path == appliance.MONITORING:
            return metrics
        assert path.startswith(appliance.MONITORING_QUERY + "?")
        params = parse_qs(urlsplit(path).query)
        assert params["names"] == sorted(metric["id"] for metric in metrics)
        assert params["interval"] == ["MINUTES5"]
        return results
    fields = appliance.partition_check(read, NOW)
    assert fields["vc_partition_details"] == [{"partition": "/storage/log", "used_percent": 90, "remaining_gb": 1}]
    assert execute("VC-018", **fields)["risk_level"] == "P2"
    results[1]["data"] = ["3"]
    fields = appliance.partition_check(read, NOW, "8.0.3")
    result = execute("VC-018", **fields)
    assert result["result_status"] == "passed"
    assert "该版本 vCenter 不提供根分区、启动分区的使用率" in result["evidence"]["fault_detail"]
    assert result["evidence"]["observed_detail"]["maintenance_rows"] == [["/storage/log", "30", "7"]]
    results.clear()
    assert appliance.partition_check(read, NOW, "8.0.3")["vc_partition_max_used_percent"] is None


def test_services_and_certificate_chains_ignore_native_credentials_and_inactive_sts(execute):
    def services(path):
        assert path == "/api/vcenter/services"
        return {"vpxd": {"startup_type": "AUTOMATIC", "state": "STOPPED", "name_key": "internal.resource.name"}}
    service = appliance.service_check(services)
    assert service["vc_auto_service_issues"] == [{"service": "vCenter Server", "state": "已停止"}]
    assert execute("VC-019", **service)["risk_level"] == "P2"
    calls = []
    def decode(value):
        calls.append(value)
        return {"days_remaining": 30, "subject": "证书主体"}
    def read(path):
        assert path == appliance.SIGNING_CERTIFICATE
        return {"active_cert_chain": {"cert_chain": ["active", "issuer"]}, "signing_cert_chains": [{"cert_chain": ["old"]}]}
    fields = appliance.signing_certificate_check(read, decode)
    assert calls == ["active"] and execute("VC-020", **fields)["risk_level"] == "P1"
    assert not appliance.supports_certificate_checks("8.0.2")
    assert appliance.supports_certificate_checks("8.0.3")


def test_trusted_root_accepts_base64_wrapped_pem(monkeypatch):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    decoded = []
    monkeypatch.setattr(collector, "_decode_der_certificate", lambda raw: (decoded.append(raw), {"notAfter": "fixture"})[1])
    monkeypatch.setattr(collector, "_certificate_details", lambda *_: {"days_remaining": 45})
    pem = ssl.DER_cert_to_PEM_cert(b"offline-fixture")
    encoded = base64.b64encode(pem.encode("ascii")).decode()
    assert collector._decode_appliance_certificate(encoded) == {"days_remaining": 45}
    assert collector._decode_appliance_certificate("Bag attributes\n" + pem + "\nCertificate details") == {"days_remaining": 45}
    rows, complete = appliance._certificate_rows({"cert_chain": [pem + "\n" + pem]}, collector._decode_appliance_certificate)
    assert complete and len(rows) == 2
    assert decoded == [b"offline-fixture"] * 4


def test_drs_rule_evaluates_actual_powered_on_placement():
    class AntiAffinity(NS):
        pass
    class Affinity(NS):
        pass
    class VmHost(NS):
        pass
    api = NS(cluster=NS(AffinityRuleSpec=Affinity, AntiAffinityRuleSpec=AntiAffinity, VmHostRuleInfo=VmHost))
    placement = NS(powerState="poweredOn", host=NS(_moId="host-1"))
    vms = [NS(_moId="vm-1", name="副本甲", runtime=placement), NS(_moId="vm-2", name="副本乙", runtime=placement)]
    rule = AntiAffinity(enabled=True, name="业务副本分散", vm=vms)
    assert sdk.drs_placement(NS(rule=[rule]), api) == [
        {"rule": "业务副本分散", "policy": "虚拟机应分布在不同主机", "vms": ["副本乙", "副本甲"]}
    ]
    vms[1].runtime = NS(powerState="poweredOff")
    assert sdk.drs_placement(NS(rule=[rule]), api) == []
    vms[1].runtime = NS(powerState="poweredOn")
    assert sdk.drs_placement(NS(rule=[rule]), api) is None


def test_distributed_switch_disabled_health_not_pass_and_member_status_has_priority(execute):
    dvs = vim.dvs.VmwareDistributedVirtualSwitch
    host = NS(_moId="host-1", name="主机一")
    config = NS(host=[NS(config=NS(host=host))], healthCheckConfig=[
        dvs.VlanMtuHealthCheckConfig(enable=False), dvs.TeamingHealthCheckConfig(enable=False),
    ])
    member = NS(host=host, status="outOfSync")
    switch = NS(_moId="dvs-1", name="交换机一", config=config, runtime=NS(hostMemberRuntime=[member]))
    result = distributed_switch_checks([switch], [], vim)
    assert execute("NET-017", **result)["risk_level"] == "P2"
    assert execute("NET-018", **result)["result_status"] == "not_applicable"
    config.healthCheckConfig[0].enable = True
    member.status = "up"
    member.healthCheckResult = [dvs.VlanHealthCheckResult(uplinkPortKey="1", untrunkedVlan=[vim.NumericRange(start=20, end=25)])]
    observed = distributed_switch_checks([switch], [], vim)
    assert observed["dvs_health_issues"][0]["vlans"] == "20–25"
    assert execute("NET-018", **observed)["risk_level"] == "P3"


def test_customer_detail_and_home_share_units_from_saved_evidence(execute, definitions):
    fields = sdk.guest_disk_space(NS(toolsRunningStatus="guestToolsRunning", disk=[
        NS(diskPath="/var", capacity=10 * sdk.GB, freeSpace=sdk.GB // 4),
    ]), "poweredOn", False, False, True)
    rule = definitions["VSL-VM-025"]
    result = execute("VM-025", **fields)
    category_id = RULE_TO_CATEGORY[rule.rule_id]
    evidence = result["evidence"]
    obj = {"object_key": "object-1", "object_type": "VirtualMachine", "object_name": "测试对象", "risk_level": "P2"}
    category = {"category_id": category_id, "title": rule.report_fields.title_zh, "priority": "P2",
                "affected_object_count": 1, "affected_objects": [obj], "source_rule_ids": [rule.rule_id]}
    source = {**obj, "category_id": category_id, "run_id": "run", "rule_id": rule.rule_id, "evidence": evidence,
              "observed_detail": evidence["observed_detail"], "business_impact": rule.report_fields.business_impact_zh,
              "remediation": rule.report_fields.remediation_zh, "remediation_steps": rule.remediation.steps_zh}
    view = build_problem_display(NS(asset_inventory={"details": {}}, remediation_plan=[]), category, [source], [])
    assert view["technical"]["headers"] == ["对象名称", "分区", "容量（GB）", "剩余空间（GB）", "剩余比例（%）"]
    assert view["technical"]["rows"] == [["测试对象", "/var", "10", "0.25", "2.5"]]
    assert view["steps"] and view["impact"] and view["remediation"]
    assert "VSL-" not in str(view)
    assert "2.5%" in attention_facts({"run_id": "run", "categories": [category], "findings": [source]})[category_id]


def test_permissions_both_consumers_share_one_read():
    calls = []
    role = NS(roleId=-1, name="Admin")
    row = NS(roleId=-1, principal="synthetic-principal", propagate=True, entity=NS(name="测试对象"))
    manager = NS(roleList=[role], RetrieveAllPermissions=lambda: (calls.append(True), [row])[1])
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    collector._metrics = CollectionMetrics()
    content = NS(authorizationManager=manager)
    with collector._metrics.phase("permissions"):
        assert collector._role_permission_inheritance_issues(content)[0]["entity"] == "测试对象"
        assert collector._vcenter_admin_principals(content) == ["synthetic-principal"]
    assert len(calls) == 1 and collector._metrics.data["stages"]["permissions"]["object_count"] == 1


def test_storage_policy_four_gets_share_one_session_and_leave_data_intact(monkeypatch):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    collector._service_instance = NS()
    collector._metrics = CollectionMetrics()
    calls, workers, progress = [], [], []
    gate = Barrier(4)
    payload = {"overall_compliance": "COMPLIANT", "vm_home": {"status": "COMPLIANT"}, "disks": {}}

    def request(method, path, headers):
        calls.append((method, path))
        return "session" if method == "POST" else payload

    def read(connection, method, path, headers):
        assert method == "GET" and headers["vmware-api-session-id"] == "session"
        gate.wait(timeout=3)
        workers.append(path)
        return payload

    monkeypatch.setattr(collector, "_rest_request", request)
    monkeypatch.setattr(collector, "_read_rest_response", read)
    monkeypatch.setattr(collector, "_new_rest_connection", lambda: NS(close=lambda: None))
    monkeypatch.setattr(collector, "_vm_on_vsan", lambda vm: True)
    collector._progress = lambda stage, percent: progress.append(stage)
    vms = [NS(_moId=f"vm-{index}") for index in range(5)]
    with collector._metrics.phase("storage_policy"):
        collector._prefetch_rest_storage_policies(vms)
    assert len(calls) == 2 and len(workers) == 4
    assert all(collector._rest_storage_policy_compliance(vm)["overall_compliance"] == "COMPLIANT" for vm in vms)
    assert progress == ["collecting_storage_policy:0/5", "collecting_storage_policy:1/5", "collecting_storage_policy:5/5"]


def test_storage_policy_circuit_does_not_issue_later_waves(monkeypatch):
    collector = PyVmomiCollector("offline.invalid", "fake", "fake")
    collector._service_instance = NS()
    collector._rest_session_id = "session"
    monkeypatch.setattr(collector, "_vm_on_vsan", lambda vm: True)
    monkeypatch.setattr(collector, "_rest_request", lambda *args: {"overall_compliance": "COMPLIANT"})
    monkeypatch.setattr(collector, "_new_rest_connection", lambda: NS(close=lambda: None))
    visited = []
    def read(connection, method, path, headers):
        visited.append(path)
        if "vm-1/" in path:
            raise HTTPError(path, 503, "offline", None, None)
        return {"overall_compliance": "COMPLIANT"}
    monkeypatch.setattr(collector, "_read_rest_response", read)
    collector._prefetch_rest_storage_policies([NS(_moId=f"vm-{index}") for index in range(8)])
    assert len(visited) == 4
    assert collector._rest_policy_skipped == {"vm-5", "vm-6", "vm-7"}
