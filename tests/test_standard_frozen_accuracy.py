"""This acceptance fixture is offline synthetic, not captured vCenter traffic."""
from __future__ import annotations

import importlib.util
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest


@pytest.fixture(scope="module")
def frozen_harness():
    source = Path(__file__).with_name("fixtures") / "standard_frozen" / "frozen_accuracy.py"
    spec = importlib.util.spec_from_file_location("vlp22_frozen_accuracy", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assert_desktop_object_additions(actual, *, full_sdk):
    """The frozen hosts lack these SDK properties; the two VMs explicitly have 8192 MiB."""
    host_fields = (
        "esxi_version", "esxi_build", "esxi_full_name", "host_vendor", "host_model", "host_serial_number",
        "host_bios_version", "host_cpu_model", "host_cpu_packages", "host_cpu_cores", "host_cpu_threads",
        "host_cpu_mhz", "host_memory_bytes", "host_boot_time", "host_uptime_seconds", "host_in_maintenance_mode",
        "host_cluster_name", "host_config_issues",
    )
    hosts, vms = ((3, 4), (7, 8)) if full_sdk else ((0, 1), (4, 5))
    expected = {}
    for index in hosts:
        prefix = f"$.objects[{index}].properties."
        expected.update({prefix + key: None for key in host_fields})
        expected[prefix + "_desktop_enrichment_fields"] = list(host_fields)
    for index in vms:
        prefix = f"$.objects[{index}].properties."
        expected[prefix + "vm_memory_configured_mb"] = 8192
        expected[prefix + "_desktop_enrichment_fields"] = ["vm_memory_configured_mb"]
    assert len(expected) == 42
    for path, value in expected.items():
        assert actual[path] == {
            "path": path, "before_present": False, "after_present": True, "before": None, "after": value,
        }
    return set(expected)


def _run_comparison(harness, compare):
    executions = []
    decisions = []
    execute = harness.execute_rules

    def capture(raw):
        rows = execute(raw)
        executions.append([(row["rule_id"], row["object_type"], row["object_key"]) for row in rows])
        decisions.append([(row.get("result_status"), row.get("status"), row.get("risk_level")) for row in rows])
        return rows

    with patch.object(harness, "execute_rules", capture):
        report = compare()
    assert len(executions) == 2 and executions[0] == executions[1]
    assert decisions[0] == decisions[1]
    assert len(set(executions[1])) == len(executions[1])
    return report, {key: index for index, key in enumerate(executions[1])}


def _assert_exact_missing_license_correction(report, rule_indices, *, full_sdk):
    """Check the authorized license corrections and separately specified raw-object additions.

    This SDK fixture has product descriptions but deliberately stubs out license
    assignment. It cannot certify assignment, expiry, a name or evaluation mode.
    No ignored timestamp/field list in the historical harness is expanded.
    """
    hosts = (3, 4) if full_sdk else (0, 1)
    pairs = zip(hosts, ("frozen-esxi-a", "frozen-esxi-b"), strict=True)
    actual = {item["path"]: item for item in report["differences"]}
    assert len(actual) == len(report["differences"]) == report["difference_count"]
    expected_paths = set()
    reference_name = "VMware vSphere Enterprise Plus"
    before_status = "已从主机 product.licenseProductName 采集授权名称，未发现到期字段"
    after_status = "仅有主机产品信息，不能确认授权分配与到期状态"
    before_values = {
        "assigned": True, "name": reference_name, "edition": "Enterprise Plus",
        "is_evaluation": False, "expiration_date": "永久授权",
        "expiration_days": 999999, "probe_status": before_status,
    }
    for object_index, name in pairs:
        rule_index = rule_indices[("VSL-HOST-023", "HostSystem", "host-" + name)]
        evidence = {"schema": "entity-license-v1", "entity_id": "host-" + name,
                    "assignment_status": "unknown", "assigned": None, "expiration_state": "unknown",
                    "reason": after_status, "source": "HostSystem.config.product", "query_status": "not_queried",
                    "required_product_name": reference_name, "required_product_version": None}
        after_values = {
            "assigned": None, "name": None, "edition": None, "product_version": None,
            "is_evaluation": None, "expiration_date": None, "expiration_at": None,
            "expiration_days": None, "assignment_status": "unknown", "expiration_state": "unknown",
            "perpetual_evidence": None, "probe_status": after_status, "evidence": evidence,
            "required_product_name": reference_name, "required_product_version": None,
        }
        for prefix in (f"$.objects[{object_index}].properties.", f"$.rules[{rule_index}].evidence.observed_detail."):
            for key, value in after_values.items():
                path = prefix + "host_license_" + key
                expected_paths.add(path)
                item = actual[path]
                assert item["before"] == before_values.get(key)
                assert item["after"] == value
                if key not in before_values:
                    assert item["before_present"] is False and item["after_present"] is True
        for suffix, before_value, after_value in [
            ("evidence.current_value", 999999, None), ("observed_value", "999999", "None")
        ]:
            path = f"$.rules[{rule_index}]." + suffix
            expected_paths.add(path)
            assert (actual[path]["before"], actual[path]["after"]) == (before_value, after_value)
        for suffix in ("evidence.evidence_summary_zh", "evidence.fault_detail"):
            path = f"$.rules[{rule_index}]." + suffix
            expected_paths.add(path)
            before_text, after_text = actual[path]["before"], actual[path]["after"]
            for text in (before_text, after_text):
                assert "分配状态无法确认" in text and "资料不足" in text
                assert all(word not in text for word in ("授权有效", "状态正常", "永久授权"))
            assert reference_name in before_text  # Retained only as an unbound reference.
            assert after_status in after_text
    assert len(expected_paths) == 68
    desktop_paths = _assert_desktop_object_additions(actual, full_sdk=full_sdk)
    role_paths = set()
    for index in ((7, 8) if full_sdk else (4, 5)):
        path = f'$.objects[{index}].properties.vm_identity'
        role_paths.add(path)
        assert actual[path] == {'path': path, 'before_present': False, 'after_present': True, 'before': None,
                               'after': {'managed_by_extension': '', 'managed_by_type': '',
                                         'vapp_products': [], 'annotation_role': None}}
    expected_paths |= _assert_standard_grade_evidence(actual, rule_indices, full_sdk)
    assert set(actual) == expected_paths | desktop_paths | role_paths | _assert_conclusion_corrections(actual, rule_indices, full_sdk)


def _assert_standard_grade_evidence(actual, indices, full_sdk):
    """Only the reviewed raw fields and evidence presentation may differ."""
    expected = set()

    def change(path, before, after, presence=None):
        item = {"path": path, "before": before, "after": after}
        if presence is not None:
            item.update(before_present=presence[0], after_present=presence[1])
        assert actual[path] == item
        expected.add(path)

    hosts, stores = ((3, 4), (5, 6)) if full_sdk else ((0, 1), (2, 3))
    for index in hosts:
        for field, value in (("host_storage_paths_all_down", False), ("physical_nic_link_p2", False), ("physical_nic_uplink_down", [])):
            change(f"$.objects[{index}].properties.{field}", None, value, (False, True))
    for index in stores:
        for field, value in (("datastore_paths_all_down", False), ("datastore_paths_degraded", False), ("vsan_standard_health", None)):
            change(f"$.objects[{index}].properties.{field}", None, value, (False, True))
    for name in ("frozen-esxi-a", "frozen-esxi-b"):
        index = indices["VSL-HOST-019", "HostSystem", "host-" + name]
        prefix = f"$.rules[{index}].evidence."
        summary = "已读取的物理上联链路正常"
        change(prefix + "evidence_summary_zh", f"主机 {name} 存在 0 个物理网卡链路异常。", f"{name}，{summary}。")
        change(prefix + "expected_detail.expected_link_state", "所有承载业务的物理上行链路应为 up 且速率不低于 1Gbps。", None, (True, False))
        change(prefix + "expected_detail.physical_nic_link_issue_count", 0, None, (True, False))
        for field, value in (
            ("expected_detail.expected_value", 0), ("fault_detail", summary), ("observed_detail.current_value", 0),
            ("observed_detail.maintenance_rows", []), ("observed_detail.maintenance_summary_zh", summary),
        ):
            change(prefix + field, None, value, (False, True))
        change(prefix + "recommended_action_zh", "检查异常 vmnic 的物理链路、交换机端口、模块和速率协商状态。",
               "检查物理交换机端口、网线、光模块、网卡驱动固件和链路协商配置，恢复链路冗余和速率。")
    assert len(expected) == 30
    return expected


def _assert_conclusion_corrections(actual, rule_indices, full_sdk):
    expected = set()
    allocation_scope = "只统计开机、非模板的虚拟机（含系统虚拟机）。"
    source_addition = "host.vm[].runtime.powerState, host.vm[].config.template, "

    def assert_change(path, before, after, *, added=False):
        change = {"path": path, "before": before, "after": after}
        if added:
            change.update(before_present=False, after_present=True)
        assert actual[path] == change
        expected.add(path)

    def assert_resource_source(path):
        before = actual[path]["before"]
        after = before.replace("host.vm[].config.hardware.numCPU, ", source_addition + "host.vm[].config.hardware.numCPU, ")
        assert after != before
        assert_change(path, before, after)

    hosts, stores = ((3, 4), (5, 6)) if full_sdk else ((0, 1), (2, 3))
    resource_rules = [rule_indices[("VSL-HOST-026", "HostSystem", key)] for key in ("host-frozen-esxi-a", "host-frozen-esxi-b")]
    for index, name in zip(hosts, ("frozen-esxi-a", "frozen-esxi-b"), strict=True):
        prefix = f"$.objects[{index}].properties."
        assert_change(prefix + "affected_storage_paths", [], None)
        assert_change(prefix + "host_resource_allocation_scope", None, allocation_scope, added=True)
        assert_resource_source(prefix + "host_resource_collector_source")
        old_source, new_source = "config.certificate", "vCenter 主机配置"
        assert_change(prefix + "host_certificate_probe_method", old_source, new_source)
        certificate = rule_indices[("VSL-HOST-008", "HostSystem", "host-" + name)]
        evidence = f"$.rules[{certificate}].evidence."
        assert_change(evidence + "observed_detail.host_certificate_probe_method", old_source, new_source)
        details = f"主机：{name}；主体：CN=esxi；签发者：CN=lab-ca；到期时间：2099-01-01；剩余天数：26368；指纹：AA:BB；探测方式："
        assert_change(evidence + "fault_detail", details + old_source, details + new_source)
    for index in stores:
        prefix = f"$.objects[{index}].properties."
        assert_change(prefix + "alarm_count", 0, None)
        for name in ("latency_host_name", "latency_operation"):
            assert_change(prefix + name, None, None, added=True)
        if full_sdk:
            assert_change(prefix + "latency_unread_host_count", None, stores.index(index) + 1, added=True)
            assert_change(prefix + "latency_disconnected_host_count", None, 0, added=True)
    for index in resource_rules:
        prefix = f"$.rules[{index}].evidence."
        assert_resource_source(prefix + "observed_detail.host_resource_collector_source")
        path = prefix + "evidence_summary_zh"
        before = actual[path]["before"]
        assert_change(path, before, before + allocation_scope)
    if full_sdk:
        for index in (0, *hosts):
            assert_change(f"$.objects[{index}].properties.lifecycle_collection_date", None, "2026-10-22", added=True)
        for rule, kind, key in (
            ("VSL-VC-002", "vCenter", "synthetic-instance-uuid"),
            ("VSL-HOST-027", "HostSystem", "host-frozen-esxi-a"),
            ("VSL-HOST-027", "HostSystem", "host-frozen-esxi-b"),
        ):
            index = rule_indices[(rule, kind, key)]
            assert_change(f"$.rules[{index}].evidence.observed_detail.lifecycle_collection_date", None, "2026-10-22")
        for unread, name in enumerate(("frozen-local", "frozen-shared"), start=1):
            index = rule_indices[("VSL-DS-003", "Datastore", "datastore-" + name)]
            prefix = f"$.rules[{index}].evidence."
            before = f"数据存储 {name} 的读写延迟资料不足。"
            after = before + f"另有 {unread} 台挂载主机未取得数据。"
            assert_change(prefix + "observed_detail.latency_disconnected_host_count", None, 0)
            assert_change(prefix + "observed_detail.latency_unread_host_count", None, unread)
            assert_change(prefix + "evidence_summary_zh", before, after)
            assert_change(prefix + "fault_detail", before, after)
        _assert_collection_metrics(actual["$.collection_metrics"])
        expected.add("$.collection_metrics")
    else:
        for index in (4, 5):
            prefix = f"$.objects[{index}].properties."
            for field in ("storage_policy_collection_status", "storage_policy_compliance.collection_status"):
                assert_change(prefix + field, "not_collected", "not_applicable")
    return expected


def _assert_collection_metrics(change):
    assert change["before_present"] is False and change["before"] is None and change["after_present"] is True
    metrics = change["after"]
    expected_counts = {
        "connection": 1, "inventory": 9, "cluster": 2, "host": 2, "storage": 2, "portgroups": 0, "vm": 2,
        "performance": 0, "alarms": 0, "permissions": 0, "tasks_events": 0, "certificates": 2,
        "storage_policy": 0, "vsan": 2, "license": 2, "appliance": 0,
    }
    assert {name: stage["object_count"] for name, stage in metrics["stages"].items()} == expected_counts
    assert sum(stage["soap_calls"] for stage in metrics["stages"].values()) == metrics["property_snapshot"]["soap_methods"]
    for stage in metrics["stages"].values():
        assert stage["rest_calls"] == stage["query_perf_calls"] == 0
        assert stage["elapsed_seconds"] >= 0
        if stage["started_at"] is None:
            assert stage["finished_at"] is None
        else:
            assert datetime.fromisoformat(stage["started_at"]) <= datetime.fromisoformat(stage["finished_at"])
    assert metrics["property_snapshot"]["cache_hits"] > 0
    assert metrics["property_snapshot"]["cache_capacity"] >= metrics["property_snapshot"]["cached_properties"]
    assert metrics["soap_retries"] == metrics["soap_relogin_attempts"] == metrics["soap_relogins"] == 0


def test_before_after_synthetic_full_fields_rules_evidence(frozen_harness):
    report, rule_indices = _run_comparison(frozen_harness, frozen_harness.run)
    assert report["real_response_replay"] is False
    _assert_exact_missing_license_correction(report, rule_indices, full_sdk=False)
    assert report["objects_compared"] == 6
    assert report["rule_results_compared"] == 106
    assert report["rule_evidence_leaves_compared"] > 1000


def test_full_collect_sdk_batch_path_matches_frozen_start_and_closes_scope(frozen_harness):
    outcome, rule_indices = _run_comparison(frozen_harness, frozen_harness.run_full_sdk)
    _assert_exact_missing_license_correction(outcome, rule_indices, full_sdk=True)
    assert outcome["rule_results_compared"] == 154
    # The unmodified historical harness still regards any difference as a fail.
    assert outcome["passed"] is False
    for key in ("original", "optimized", "cancelled", "cancelled_immediately_after_connect", "audit_attachment_failure"):
        assert outcome[key]["network_attempt_count"] == 0
    for key in ("optimized", "cancelled", "cancelled_immediately_after_connect", "audit_attachment_failure"):
        assert outcome[key]["scope_closed"]
        assert outcome[key]["disconnect_original_connected_instance"]
    assert outcome["optimized"]["scope_created"]
    assert outcome["optimized"]["scope_cache_empty"]
    assert outcome["cancelled_status"] == "cancelled"
    assert outcome["audit_attachment_failure"]["raised_error"] == {
        "type": "RuntimeError", "message": "offline synthetic audit attachment failure"}
    assert outcome["optimized"]["calls"].get("RetrievePropertiesEx", 0) > 0
    assert outcome["optimized"]["object_observations"]
    assert all(item["run_id"] == "frozen-full-sdk" for item in outcome["optimized"]["object_observations"])
    assert all(item["vcenter_instance_uuid"] == "synthetic-instance-uuid" for item in outcome["optimized"]["object_observations"])
    assert outcome["optimized"]["service_instance_cleared"] is True
    assert outcome["optimized"]["rest_cache_cleared"] is True


def test_full_collect_audit_attachment_failure_releases_connection_and_propagates(frozen_harness):
    import vstacklens.collection.pyvmomi_collector as module
    raw, audit = frozen_harness.collect_full_sdk(module, audit_fail=True)
    assert audit["raised_error"] == {"type": "RuntimeError", "message": "offline synthetic audit attachment failure"}
    assert raw["collection_status"] == "raised"
    assert audit["scope_created"] and audit["scope_closed"] and audit["scope_cache_empty"]
    assert audit["disconnect_original_connected_instance"]
    assert audit["service_instance_cleared"] and audit["rest_cache_cleared"]
    assert audit["network_attempt_count"] == 0


def test_full_collect_cancel_immediately_after_connect_still_disconnects(frozen_harness):
    import vstacklens.collection.pyvmomi_collector as module
    raw, audit = frozen_harness.collect_full_sdk(module, cancel_after_connect=True)
    assert raw["collection_status"] == "cancelled"
    assert audit["disconnect_original_connected_instance"]
    assert audit["scope_closed"] and audit["scope_cache_empty"]
    assert audit["service_instance_cleared"] and audit["rest_cache_cleared"]
    assert audit["network_attempt_count"] == 0


@pytest.mark.parametrize("module_kind", ["before", "after"])
def test_independent_expectations_units_identity_relations_missing(frozen_harness, module_kind):
    if module_kind == "before":
        module = frozen_harness.load_module("vstacklens.collection._vlp22_independent_before", frozen_harness.BACKUP)
    else:
        import vstacklens.collection.pyvmomi_collector as module
    raw = frozen_harness.collect_synthetic(module, frozen_harness.frozen_graph())
    frozen_harness.check_independent_expected(raw)


@pytest.mark.parametrize("module_kind", ["before", "after"])
def test_missing_performance_samples_preserve_minimum_and_window(frozen_harness, module_kind):
    from types import SimpleNamespace as NS
    from vstacklens.collection.collection_plan import CollectionPlan, PerformanceMetricRequest
    if module_kind == "before":
        module = frozen_harness.load_module("vstacklens.collection._vlp22_perf_before", frozen_harness.BACKUP)
    else:
        import vstacklens.collection.pyvmomi_collector as module
    plan = CollectionPlan(performance_metrics=[PerformanceMetricRequest(object_type="VirtualMachine",
                           metric="cpu_ready_percent", window_minutes=120, minimum_samples=3)])
    sampler = module._PerformanceSampler.__new__(module._PerformanceSampler)
    sampler.perf_manager = NS()
    sampler.plan = plan
    sampler.counter_ids = {"cpu.ready.summation": 7}
    calls = []
    def query(entity, counters, window, **kwargs):
        calls.append((counters, window))
        return [(3000, 300, "cpu.ready.summation"), (0, 300, "cpu.ready.summation")]
    sampler._query = query
    options = {} if module_kind == "before" else {"vcpu_count": 1}
    assert sampler.metric(NS(), "cpu_ready_percent", **options) is None
    assert calls == [([7], 120)]
    sampler._query = lambda *_, **kw: [(3000, 300, "cpu.ready.summation"), (0, 300, "cpu.ready.summation"), (6000, 300, "cpu.ready.summation")]
    assert sampler.metric(NS(), "cpu_ready_percent", **options) == 1.0


@pytest.mark.parametrize("module_kind", ["before", "after"])
def test_alarm_timeout_retains_real_failure_and_other_alarm(frozen_harness, module_kind):
    from types import SimpleNamespace as NS
    if module_kind == "before":
        module = frozen_harness.load_module("vstacklens.collection._vlp22_fault_before", frozen_harness.BACKUP)
    else:
        import vstacklens.collection.pyvmomi_collector as module
    collector = module.PyVmomiCollector("offline.invalid", "synthetic", "placeholder", ssl_verify=True)
    class BrokenEntity:
        _moId = "host-synthetic-denied"
        @property
        def name(self):
            raise TimeoutError("offline synthetic timeout")
    states = [
        NS(overallStatus="red", alarm=NS(_moId="alarm-1", info=NS(name="Lost connection")), entity=BrokenEntity()),
        NS(overallStatus="red", alarm=NS(_moId="alarm-2", info=NS(name="Disk red")), entity=NS(_moId="host-2", name="healthy-identity")),
    ]
    root = NS(triggeredAlarmState=states)
    if module_kind == "before":
        rows = collector._global_red_alarm_details([root])
    else:
        rows = [detail for _, detail in collector._read_active_alarm_rows(NS(rootFolder=root)).rows]
    assert len(rows) == 2
    assert any(row["entity_name"] == "healthy-identity" for row in rows)
    assert collector._collection_warnings
    assert any(row["context"] == "alarm.details.entity.name" for row in collector._collection_warnings)
