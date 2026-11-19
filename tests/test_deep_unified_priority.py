from datetime import timedelta
from types import SimpleNamespace as NS

import pytest

from test_deep_historical_attention import raw_event
from test_deep_knowledge_rules import END, HOST, fixture_dataset, record
from test_deep_performance_basis import dataset_with_ready
from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.contracts import Capability, DeepEntity
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.policies import default_threshold_registry
from vstacklens.deep.provenance import policy_snapshot
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.uplink_redundancy import collect_storage_bindings


def _rule(rule_id):
    return next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == rule_id)


def _analyze(dataset, *rule_ids):
    rules = tuple(_rule(rule_id) for rule_id in rule_ids)
    for requirement in {name for rule in rules for name in rule.requires}:
        if capability := dataset.capability.get(requirement):
            capability.status = type(capability.status).AVAILABLE
        else:
            dataset.capability.capabilities.append(Capability(id=requirement, name=requirement, status="AVAILABLE"))
    return DeepAnalyzer().analyze(dataset, rules=rules)


@pytest.mark.parametrize("rule_id,kind", [("STO-DEEP-004", "config"), ("VSAN-DEEP-001", "vsan")])
def test_capacity_regrades_actual_usage_even_with_the_old_flag(rule_id, kind):
    dataset = fixture_dataset()
    for used in [74.9, 75, 80, 90, None]:
        entity = DeepEntity(type="Datastore", stable_id=str(used), display_ref=str(used))
        row = record(dataset, entity, kind, used, rule=rule_id)
        row.finding = used is not None and used >= 80
        dataset.records.append(row)
    result = _analyze(dataset, rule_id)
    assert {item.entities[0].stable_id: item.display_priority for item in result.findings} == {"75": "P3", "80": "P2", "90": "P1"}
    assert {item.scope.scope_id: item.status for item in result.rule_results[0].object_results}["None"] == "INSUFFICIENT_DATA"
    assert not dataset.records[1].finding


def test_vsan_datastore_is_graded_once_when_both_capacity_sources_are_available():
    dataset = fixture_dataset()
    target = DeepEntity(type="Datastore", stable_id="ds-vsan", display_ref="示例 vSAN")
    dataset.records = [record(dataset, target, kind, 90, rule=rule_id)
                       for kind, rule_id in (("config", "STO-DEEP-004"), ("vsan", "VSAN-DEEP-001"))]
    result = _analyze(dataset, "STO-DEEP-004", "VSAN-DEEP-001")
    assert [(item.rule_id, item.display_priority) for item in result.report.findings] == [("VSAN-DEEP-001", "P1")]


def test_thin_overcommit_uses_storage_summary_and_strict_standard_boundary():
    dataset = fixture_dataset()
    collector = PyVmomiDeepCollector("fixture.invalid", "readonly", "dummy")
    stores = [NS(name=label, summary=NS(capacity=100, freeSpace=25, uncommitted=amount))
              for label, amount in [("边界", 75), ("超配", 76), ("缺字段", None)]]
    dataset.records = collector._thin_provision_records(stores, dataset.dataset_id, END.isoformat())
    result = _analyze(dataset, "STO-DEEP-005")
    assert [(row.entities[0].display_ref, row.display_priority) for row in result.findings] == [("超配", "P3")]
    assert "151.00%" in result.findings[0].fact
    assert {row.status for row in result.rule_results[0].object_results} == {"PASS", "FINDING", "INSUFFICIENT_DATA"}


def test_high_cpu_or_memory_reservation_is_graded_with_other_fields_missing():
    dataset = fixture_dataset()
    values = [
        {"cpu_reservation_mhz": 4000, "vcpu_count": 2},
        {"memory_reservation_mb": 2048, "memory_configured_mb": 4096},
        {"memory_reservation_mb": 2048},
        {"cpu_reservation_mhz": 8000, "vcpu_count": 2, "is_template": True},
    ]
    for index, value in enumerate(values):
        vm = DeepEntity(type="VirtualMachine", stable_id=str(index), display_ref=f"虚拟机 {index}")
        dataset.records.append(record(dataset, vm, "config", value, rule="VM-DEEP-005"))
    result = _analyze(dataset, "VM-DEEP-005")
    assert {(row.entities[0].stable_id, row.display_priority) for row in result.findings} == {("0", "P3"), ("1", "P3")}
    assert {row.scope.scope_id: row.status for row in result.rule_results[0].object_results}["2"] == "INSUFFICIENT_DATA"


def test_storage_paths_split_per_device_without_treating_unknown_as_down():
    dataset = fixture_dataset()
    issues = [dict(lun_ref=key, usable_path_count=usable, failed_path_count=failed, unknown_path_count=unknown,
                   path_count=usable + failed + unknown)
              for key, usable, failed, unknown in [("全部断开", 0, 2, 0), ("部分断开", 1, 1, 0), ("可能在线", 0, 1, 1)]]
    row = record(dataset, HOST, "config", {"shared_scope_verified": True, "issues": issues}, rule="STO-DEEP-003")
    row.finding = True
    dataset.records = [row]
    result = _analyze(dataset, "STO-DEEP-003")
    assert {item.occurrences[0].object_name: item.display_priority for item in result.findings} == {"全部断开": "P1", "部分断开": "P2"}
    assert {item.status for item in result.rule_results[0].object_results} == {"FINDING", "INSUFFICIENT_DATA"}
    assert all(item.evidence[0].derivation == [row.raw_pointer] for item in result.findings)


def test_sensor_and_vsan_checks_retain_the_original_color_per_component():
    dataset = fixture_dataset()
    cluster = DeepEntity(type="ClusterComputeResource", stable_id="cluster", display_ref="集群")
    dataset.records = [
        record(dataset, HOST, "hardware", {"issues": [{"sensor": "控制器", "status": "red"}, {"sensor": "温度", "status": "yellow"}]}, rule="HARD-DEEP-001"),
        record(dataset, cluster, "vsan", {"issues": [{"component": "对象 1", "status": "red"}, {"component": "对象 2", "status": "yellow"}]}, rule="VSAN-DEEP-002"),
    ]
    result = _analyze(dataset, "HARD-DEEP-001", "VSAN-DEEP-002")
    assert {(item.rule_id, item.display_priority) for item in result.findings} == {
        ("HARD-DEEP-001", "P2"), ("HARD-DEEP-001", "P3"), ("VSAN-DEEP-002", "P1"), ("VSAN-DEEP-002", "P2"),
    }
    assert {item.evidence[0].value_summary["value"]["issues"][0]["status"] for item in result.findings} == {"red", "yellow"}


@pytest.mark.parametrize("days,priority", [(None, None), (91, None), (90, "P2"), (31, "P2"), (30, "P1"), (-1, "P1")])
def test_certificate_expiration_boundaries(days, priority):
    dataset = fixture_dataset()
    dataset.records = [record(dataset, HOST, "config", {"days_remaining": days}, rule="SEC-DEEP-003")]
    result = _analyze(dataset, "SEC-DEEP-003")
    assert [row.display_priority for row in result.findings] == ([priority] if priority else [])
    if days is None:
        assert result.rule_results[0].status == "INSUFFICIENT_DATA"


@pytest.mark.parametrize("entity_type,value,priority", [
    ("vCenter", {"assignment_status": "unassigned"}, "P1"),
    ("HostSystem", {"assignment_status": "assigned", "expiration_state": "dated", "days_remaining": -1}, "P1"),
    ("HostSystem", {"assignment_status": "assigned", "expiration_state": "dated", "days_remaining": 30}, "P2"),
    ("HostSystem", {"assignment_status": "assigned", "is_evaluation": True}, "P2"),
    ("HostSystem", {"assignment_status": "assigned", "expiration_state": "perpetual", "days_remaining": 99999}, None),
    ("vCenter", {"license_count": 6, "evaluation_license": True}, None),
])
def test_license_uses_assignment_and_preserves_unknown_host_expiry(entity_type, value, priority):
    dataset = fixture_dataset()
    target = DeepEntity(type=entity_type, stable_id="licensed-entity", display_ref="示例对象")
    row = record(dataset, target, "config", value, rule="SEC-DEEP-004")
    row.finding = True
    dataset.records = [row]
    result = _analyze(dataset, "SEC-DEEP-004")
    assert [item.display_priority for item in result.findings] == ([priority] if priority else [])
    if priority is None:
        assert result.rule_results[0].status == "INSUFFICIENT_DATA"


def test_hardware_compatibility_separates_running_and_upgrade_target_releases():
    dataset = fixture_dataset()
    for scope in ("current_release", "upgrade_target"):
        device = DeepEntity(type="HostSystem", stable_id=scope, display_ref=scope)
        row = record(dataset, device, "hardware", {"compatibility_scope": scope, "status": "DRIVER_NOT_CERTIFIED"}, rule="HARD-DEEP-003")
        row.finding = True
        dataset.records.append(row)
    result = _analyze(dataset, "HARD-DEEP-003")
    assert {item.entities[0].stable_id: item.display_priority for item in result.findings} == {"current_release": "P2", "upgrade_target": "P3"}


def test_active_alarms_on_the_same_object_use_native_grade_per_alarm():
    dataset = fixture_dataset()
    types = [("时钟告警", "red"), ("网络警告", "yellow")]
    dataset.raw_events = [
        raw_event(END - timedelta(hours=1), index, "vim.event.AlarmStatusChangedEvent", f"Alarm '{name}' changed from green to {state}", HOST)
        for index, (name, state) in enumerate(types, 1)
    ]
    dataset.records = [record(dataset, HOST, "inventory", {
        "coverage_complete": True,
        "alarms": [{"object_id": HOST.stable_id, "name": name, "active": True, "status": state} for name, state in types],
    }, selector={"inventory_kind": "triggered_alarms"})]
    result = DeepAnalyzer().analyze(dataset)
    assert {item.evidence[0].value_summary["native_alarm_states"][0]["status"]: item.display_priority
            for item in result.report.findings} == {"red": "P2", "yellow": "P3"}


def test_ha_drs_and_evc_subcases_keep_p4_out_of_customer_payload():
    dataset = fixture_dataset()
    target = DeepEntity(type="ClusterComputeResource", stable_id="cluster", display_ref="集群")
    dataset.records = [
        record(dataset, target, "config", {"ha_enabled": True, "admission_control": False, "configured_isolation_response": "shutdown"}, rule="CL-DEEP-004"),
        record(dataset, target, "config", {"enabled": True, "automation": "manual"}, rule="CL-DEEP-005"),
        record(dataset, target, "config", {"evc_enabled": False, "evc_modes": [], "host_evc_modes": {"host-a": ""}}, rule="CL-DEEP-008"),
    ]
    result = _analyze(dataset, "CL-DEEP-004", "CL-DEEP-005", "CL-DEEP-008")
    assert {(item.rule_id, item.display_priority) for item in result.findings} == {
        ("CL-DEEP-004", "P2"), ("CL-DEEP-004", "P3"), ("CL-DEEP-005", "P4"), ("CL-DEEP-008", "P4"),
    }
    assert all(item.display_priority != "P4" for item in result.report.findings)
    assert all(item.duplicates_standard for item in result.findings if item.rule_id == "CL-DEEP-004")


@pytest.mark.parametrize("value,priority", [(84.9, None), (85, "P2"), (90, "P1")])
def test_host_cpu_utilization_thresholds(value, priority):
    dataset = dataset_with_ready([value] * 6, entity_type="HostSystem")
    dataset.records[0].selector["counter"] = "cpu.usage"
    assert [item.display_priority for item in _analyze(dataset, "ENHANCED-CPU-002").findings] == ([priority] if priority else [])


def test_balloon_and_swap_are_independent_512_mb_series():
    dataset = dataset_with_ready([512] * 6, entity_type="HostSystem")
    balloon = dataset.records[0]
    balloon.selector = {"family": "enhanced.perf.memory", "counter": "mem.vmmemctl"}
    balloon.unit = "megabyte"
    swap = balloon.model_copy(deep=True)
    swap.selector["counter"] = "mem.swapped"
    swap.record_id += "-swap"
    dataset.records.append(swap)
    result = _analyze(dataset, "ENHANCED-MEM-001")
    [finding] = result.findings
    assert finding.display_priority == "P2" and "气球回收" in finding.fact and "内存交换" in finding.fact
    for row in dataset.records:
        row.metadata["sample_values"] = [512, 512, 512, 0, 0, 0]
    assert not _analyze(dataset, "ENHANCED-MEM-001").findings


@pytest.mark.parametrize("ages,priority", [([7, 31], "P3"), ([1, 7], "P2"), ([8, 32], None)])
def test_reboot_count_uses_only_seven_days_and_ignores_generic_restart(ages, priority):
    dataset = fixture_dataset()
    dataset.raw_events = [
        raw_event(END - timedelta(days=age), index + 1, "esx.audit.host.poweroff.reason.unavailable", "", HOST)
        for index, age in enumerate(ages)
    ]
    dataset.raw_events.append(raw_event(END - timedelta(minutes=3), 40, "HostRebootedEvent", "", HOST))
    result = DeepAnalyzer().analyze(dataset)
    items = [item for item in [*result.findings, *result.report.historical_attention] if item.rule_id == "knowledge.host-008"]
    [item] = items
    assert item.display_priority == priority and item.occurrences[0].count == 2
    assert len(load_knowledge_pack().errors) == 0


def test_current_uplink_status_only_grades_configured_ports():
    dataset = fixture_dataset()
    topology = record(dataset, HOST, "config", {"uplink_switches": [
        {"key": "vSwitch0", "uplink_count": 2, "uplinks": ["vmnic0", "vmnic1"]},
        {"key": "vSwitch1", "uplink_count": 3, "uplinks": ["vmnic2", "vmnic3", "vmnic4"]},
    ]}, rule="NET-DEEP-003")
    state = record(dataset, HOST, "inventory", {"vmnic_down": {
        "vmnic0": True, "vmnic1": False, "vmnic2": True, "vmnic3": False, "vmnic4": False, "vmnic5": True,
    }}, selector={"inventory_kind": "knowledge_host"})
    dataset.records = [topology, state]
    result = _analyze(dataset, "NET-DEEP-005")
    assert {item.occurrences[0].object_name: item.display_priority for item in result.findings} == {"vmnic0": "P2", "vmnic2": "P3"}


def test_storage_vmkernel_bindings_come_from_mounts_and_read_only_iscsi_query():
    calls = []
    query = lambda iScsiHbaName: calls.append(iScsiHbaName) or [NS(vnicDevice="vmk2")]
    host = NS(configManager=NS(iscsiManager=NS(QueryBoundVnics=query)))
    config = NS(
        fileSystemVolume=NS(mountInfo=[
            NS(volume=NS(type="NFS41"), mountInfo=NS(vmknicActive=True, vmknicName="{192.0.2.10:vmk3,192.0.2.11:vmk4}")),
            NS(volume=NS(type="NFS"), mountInfo=NS(vmknicActive=False, vmknicName="vmk5")),
        ]),
        storageDevice=NS(hostBusAdapter=[NS(device="vmhba1"), NS(device="vmhba64", isSoftwareBased=True)]),
    )
    assert collect_storage_bindings(host, config) == {"nfs": ["vmk3", "vmk4"], "iscsi": ["vmk2"]}
    assert calls == ["vmhba64"]
    assert collect_storage_bindings(host, config, resource_guard=lambda: "budget_exceeded") == {}
    assert calls == ["vmhba64"]


def test_current_policy_replay_is_explicit_and_does_not_mutate_saved_rule():
    dataset = fixture_dataset()
    rule = _rule("VM-DEEP-002")
    dataset.manifest.analysis_policy = policy_snapshot((rule.model_copy(update={"display_priority": "P1"}),), default_threshold_registry())
    target = DeepEntity(type="VirtualMachine", stable_id="old-vm", display_ref="虚拟机")
    row = record(dataset, target, "config", "orphaned", rule=rule.rule_id)
    row.finding = True
    dataset.records = [row]
    assert DeepAnalyzer().analyze(dataset).findings[0].display_priority == "P1"
    result = DeepAnalyzer().analyze(dataset, use_current_policy=True)
    assert [item.display_priority for item in result.findings if item.rule_id == rule.rule_id] == ["P2"]
    assert result.report.analysis_provenance["resolution_eligible"] is False
    assert dataset.manifest.analysis_policy["rules"][0]["display_priority"] == "P1"
