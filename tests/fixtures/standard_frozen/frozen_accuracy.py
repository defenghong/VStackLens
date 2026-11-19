"""Offline synthetic input only. This is NOT a replay of real SDK responses.

The actual 2026-10-22 trace contains timing metadata, not interface responses.
All semantic differences are reported. The comparison ignores only generated
result IDs and wall-clock timestamps (declared below before execution).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace as NS

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[2]
BACKUP = BASE / "collector_before.py"
FIXTURE = ROOT / "tests/test_pyvmomi_healcheck_collection.py"
FIXED_TIME = datetime(2026, 10, 22, 4, 0, tzinfo=UTC)
# IDs and generated timestamps are nonsemantic; object identity, source,
# raw_ref, measurement-window fields and observation timestamps are retained.
IGNORED_RESULT_FIELDS = {"result_id", "evaluated_at", "created_at"}
GB = 1024**3


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return FIXED_TIME if tz else FIXED_TIME.replace(tzinfo=None)


def frozen_graph():
    """Reuse checked-in synthetic builders, then add independent unit fixtures."""
    fixture = load_module("vlp22_fixture", FIXTURE)
    cluster_a = fixture._cluster("Frozen-A")
    cluster_b = fixture._cluster("Frozen-B")
    host_a = fixture._host("frozen-esxi-a", cluster_a)
    host_b = fixture._host("frozen-esxi-b", cluster_b)
    local = fixture._datastore("frozen-local", "VMFS", [host_a], 100, 25)
    shared = fixture._datastore("frozen-shared", "NFS", [host_a, host_b], 200, 120)
    vm = fixture._vm("same-display-name", host_a, [local, shared])
    vm._moId = "vm-frozen-1"
    vm.summary = NS(quickStats=NS(overallCpuUsage=0, hostMemoryUsage=4096), storage=NS(committed=12 * GB))
    vm.config.template = False
    vm.runtime.connectionState = "connected"
    disk = fixture.FakeVirtualDisk()
    disk.key, disk.unitNumber, disk.capacityInKB = 2000, 0, 10 * GB // 1024
    disk.deviceInfo = NS(label="Hard disk 1")
    disk.backing = NS(datastore=local, fileName="[frozen-local] same-display-name/disk.vmdk",
                      diskMode="persistent", thinProvisioned=True, eagerlyScrub=False, uuid="synthetic-disk-01")
    vm.config.hardware.device = [disk]
    missing = fixture._vm("same-display-name", host_b, [shared])
    missing._moId = "vm-frozen-2"
    missing.summary = NS(quickStats=NS(), storage=NS())
    missing.runtime.connectionState = "orphaned"
    missing.config.cpuAllocation.reservation = None
    missing.config.memoryAllocation.reservation = None
    missing.config.template = None
    missing.config.hardware.device = []
    return fixture, [cluster_a, cluster_b], [host_a, host_b], [local, shared], [vm, missing]


def semantic_results(results):
    cleaned = [{key: value for key, value in item.items() if key not in IGNORED_RESULT_FIELDS} for item in results]
    return sorted(cleaned, key=lambda item: (item["object_type"], item["object_key"], item["rule_id"]))


def diff(left, right, path="$"):
    if type(left) != type(right):
        return [{"path": path, "before": left, "after": right}]
    if isinstance(left, dict):
        differences = []
        for key in sorted(left.keys() | right.keys()):
            if key not in left or key not in right:
                differences.append({"path": f"{path}.{key}", "before_present": key in left,
                                    "after_present": key in right, "before": left.get(key), "after": right.get(key)})
            else:
                differences.extend(diff(left[key], right[key], f"{path}.{key}"))
        return differences
    if isinstance(left, list):
        differences = []
        if len(left) != len(right):
            differences.append({"path": path + ".length", "before": len(left), "after": len(right)})
        for index, (a, b) in enumerate(zip(left, right)):
            differences.extend(diff(a, b, f"{path}[{index}]"))
        return differences
    return [] if left == right else [{"path": path, "before": left, "after": right}]


def leaf_count(value):
    if isinstance(value, dict):
        return sum(leaf_count(item) for item in value.values())
    if isinstance(value, list):
        return sum(leaf_count(item) for item in value)
    return 1


def collect_synthetic(module, graph, wrap=None):
    fixture, clusters, hosts, stores, vms = graph
    previous_datetime = module.datetime
    module.datetime = FixedDatetime
    try:
        collector = module.PyVmomiCollector("frozen-vc.invalid", "synthetic-user", "synthetic-placeholder", ssl_verify=True)
        wrap = wrap or (lambda obj: obj)
        raw = {"objects": [
            *[collector._host_object(wrap(host)) for host in hosts],
            *[collector._datastore_object(wrap(store)) for store in stores],
            *[collector._vm_object(wrap(vm), fixture.FakeVim) for vm in vms],
        ], "collection_warnings": collector._collection_warnings}
        return raw
    finally:
        module.datetime = previous_datetime


def check_independent_expected(raw):
    objects = {(item["object_type"], item["object_key"]): item for item in raw["objects"]}
    assert len(objects) == 6
    a = objects[("VirtualMachine", "vm-frozen-1")]
    b = objects[("VirtualMachine", "vm-frozen-2")]
    p, q = a["properties"], b["properties"]
    assert a["object_name"] == b["object_name"] == "same-display-name"
    assert p["cpu_usage_mhz"] == 0 and q["cpu_usage_mhz"] is None
    assert p["memory_usage_mb"] == 4096 and q["memory_usage_mb"] is None
    assert p["storage_committed_bytes"] == 12 * GB and q["storage_committed_bytes"] is None
    assert p["cpu_reservation_mhz"] == 0 and q["cpu_reservation_mhz"] is None
    assert p["cpu_limit_mhz"] == -1  # SDK -1 means unlimited, not zero.
    assert p["vmdk_inventory"][0]["capacity_bytes"] == 10 * GB
    assert p["vmdk_inventory"][0]["device_key"] == 2000
    assert p["vmdk_inventory"][0]["file_name"] == "[frozen-local] same-display-name/disk.vmdk"
    assert p["vmdk_count"] == 1 and q["vmdk_count"] == 0  # explicitly empty device list
    assert p["datastore_names"] == ["frozen-local", "frozen-shared"]
    assert p["local_datastore_names"] == ["frozen-local"]
    assert p["vm_on_local_datastore"] is True and q["vm_on_local_datastore"] is False
    assert p["guest_os_mismatch"] is True
    assert q["orphaned_or_inaccessible"] is True
    local = objects[("Datastore", "datastore-frozen-local")]["properties"]
    shared = objects[("Datastore", "datastore-frozen-shared")]["properties"]
    assert (local["datastore_capacity_gb"], local["datastore_free_gb"], local["datastore_used_gb"], local["used_percent"]) == (100, 25, 75, 75)
    assert shared["datastore_cluster_names"] == ["Frozen-A", "Frozen-B"]
    assert shared["datastore_host_names"] == ["frozen-esxi-a", "frozen-esxi-b"]
    assert shared["datastore_cross_cluster_shared"] is True
    host = objects[("HostSystem", "host-frozen-esxi-a")]["properties"]
    assert host["host_memory_capacity_mb"] == 65536
    assert host["host_vcpu_allocated"] == 64  # 8 business VMs x 8 vCPU; vCLS excluded.
    assert host["host_hardware_health_red_count"] == 1
    assert host["cpu_usage_avg"] is None  # no sampler means unavailable, not zero.
    return {"independent_assertions": 27, "units": ["bytes", "GiB", "MiB", "MHz", "percent"],
            "relations": ["VM->datastore", "datastore->host->cluster"],
            "true_zero_distinct_from_missing": True, "abnormal_orphaned_and_red_sensor_retained": True}


def execute_rules(raw):
    from vstacklens.core.context import RunContext
    from vstacklens.inventory.normalizer import InventoryNormalizer
    from vstacklens.rules.executor import RuleExecutor
    from vstacklens.rules.registry import RuleRegistry
    from vstacklens.rules.rulepack_loader import RulePackLoader
    from vstacklens.rules.schema_validator import SchemaValidator
    import vstacklens.findings.evidence_builder as evidence_module
    import vstacklens.rules.executor as executor_module
    previous_evidence_time = evidence_module.utc_now_iso
    previous_executor_time = executor_module.utc_now_iso
    rules = [SchemaValidator().validate_rule(item) for item in RulePackLoader().load_raw(ROOT / "rulepacks/builtin-vsphere-v1")]
    registry = RuleRegistry()
    registry.register(rules)
    run = RunContext(run_id="offline-synthetic-frozen", customer_id="synthetic-customer", site_id="synthetic-site",
                     vcenter_id="synthetic-vcenter", db_path=BASE / "tests/not-opened.db")
    try:
        evidence_module.utc_now_iso = executor_module.utc_now_iso = lambda: FIXED_TIME.isoformat()
        return semantic_results(RuleExecutor().execute(run, InventoryNormalizer().normalize(raw), registry.executable_rules))
    finally:
        evidence_module.utc_now_iso = previous_evidence_time
        executor_module.utc_now_iso = previous_executor_time


def run(output_dir=None, wrap_factory=None):
    import vstacklens.collection.pyvmomi_collector as current
    before = load_module("vstacklens.collection._vlp22_start_collector", BACKUP)
    baseline = collect_synthetic(before, frozen_graph())
    graph_after = frozen_graph()
    wrapper = wrap_factory(graph_after) if wrap_factory else None
    optimized = collect_synthetic(current, graph_after, wrapper)
    expectations = check_independent_expected(baseline)
    check_independent_expected(optimized)
    before_rules, after_rules = execute_rules(baseline), execute_rules(optimized)
    differences = diff(baseline, optimized) + diff(before_rules, after_rules, "$.rules")
    # Independent expected failed rules, not merely equal counts.
    indexed = {(row["rule_id"], row["object_key"]): row for row in after_rules}
    for rule_id, key in [("VSL-VM-023", "vm-frozen-1"), ("VSL-HOST-024", "host-frozen-esxi-a")]:
        assert indexed[(rule_id, key)]["result_status"] == "failed"
        assert indexed[(rule_id, key)]["risk_level"] in {"P1", "P2", "P3", "P4"}
        assert indexed[(rule_id, key)]["evidence"]["object_key"] == key
    report = {
        "input_kind": "offline_synthetic_sdk_objects", "real_response_replay": False,
        "before_sha256": sha(BACKUP), "after_sha256": sha(Path(current.__file__)), "fixture_sha256": sha(FIXTURE),
        "ignored_differences_declared_before_run": {"rule_result_fields": sorted(IGNORED_RESULT_FIELDS),
            "wall_clock": "fixed at 2026-10-22T04:00:00Z; no observed timestamps or sampling windows removed",
            "ordering": "rules sorted only by object_type, object_key, rule_id; list field order retained"},
        "independent_expected": expectations,
        "objects_compared": len(baseline["objects"]), "raw_leaves_compared": leaf_count(baseline),
        "rule_results_compared": len(before_rules), "rule_evidence_leaves_compared": leaf_count(before_rules),
        "status_summary": dict(Counter(row["result_status"] for row in after_rules)),
        "difference_count": len(differences), "differences": differences,
        "passed": not differences,
        "limits": ["Synthetic sample covers ordinary host/datastore/VM mapping and current rules, not all real SDK shapes.",
                   "The baseline calls.ndjson contains timing only; it is not response input.",
                   "Real environment comparability is a separate acceptance gate."],
    }
    if output_dir:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        for name, value in [("frozen-accuracy.json", report), ("synthetic-before-projection.json", baseline),
                            ("synthetic-after-projection.json", optimized), ("synthetic-rule-evidence.json", after_rules)]:
            (output_dir / name).write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return report


def collect_full_sdk(module, *, cancel_at_vm=False, cancel_after_connect=False, audit_fail=False):
    """Exercise the real collect orchestration and SDK snapshot decorator offline.

    Real SDK ManagedObjects and SDK-compatible local DataObjects emulate the
    original protocol. Only unrelated vCenter-global, license and vSAN service
    calls are replaced by a declared frozen result; host/store/VM mappers run.
    """
    import copy
    from collections import Counter
    from unittest.mock import patch
    from pyVmomi import vim, vmodl
    from pyVmomi.SoapAdapter import SoapStubAdapter
    from pyVmomi.VmomiSupport import DataObject, ManagedObject
    from vstacklens.collection.collection_plan import CollectionPlan
    from vstacklens.core.context import RunContext
    import vstacklens.collection.property_snapshot as snapshot_module

    class LocalData(DataObject):
        __setattr__ = object.__setattr__

    def data(**fields):
        item = LocalData()
        for key, value in fields.items():
            setattr(item, key, value)
        return item

    class FrozenStub(SoapStubAdapter):
        def __init__(self):
            super().__init__(host="offline.invalid", path="/sdk")
            self.values, self.inventory, self.calls = {}, {}, Counter()
            self.view_index = 0

        def InvokeMethod(self, mo, info, args, outerStub=None):
            self.calls[info.name] += 1
            if info.wsdlName == "Fetch":
                self.calls["Fetch:" + args[0]] += 1
                value = self.values.get((type(mo), mo._GetMoId()), {}).get(args[0])
            elif info.name == "RetrieveContent":
                value = self.content
            elif info.name == "CreateContainerView":
                self.view_index += 1
                value = vim.view.ContainerView(f"synthetic-view-{self.view_index}", self)
                self.values[(type(value), value._GetMoId())] = {"view": [obj for kind in args[1] for obj in self.inventory.get(kind, [])]}
            elif info.name == "RetrievePropertiesEx":
                objects = []
                for spec in args[0]:
                    paths = [path for prop in spec.propSet for path in prop.pathSet]
                    for objspec in reversed(spec.objectSet):  # deliberately reverse, identity must match
                        obj = objspec.obj
                        props = self.values.get((type(obj), obj._GetMoId()), {})
                        objects.append(data(obj=obj, propSet=[data(name=name, val=props.get(name)) for name in paths], missingSet=[]))
                value = data(objects=objects, token=None)
            elif info.name in {"Destroy", "DestroyView", "CancelRetrievePropertiesEx"}:
                value = None
            else:
                value = None
            if outerStub is not None:
                return 200, outerStub._clone(value)
            return copy.deepcopy(value, {id(self): self})

    fixture, clusters, hosts, stores, vms = frozen_graph()
    stub = FrozenStub()
    kind_by_id = {id(obj): kind for kind, objects in [(vim.ClusterComputeResource, clusters), (vim.HostSystem, hosts),
                                                   (vim.Datastore, stores), (vim.VirtualMachine, vms)] for obj in objects}
    memo = {}
    def convert(value):
        if id(value) in memo:
            return memo[id(value)]
        kind = kind_by_id.get(id(value))
        if kind:
            clone = kind(value._moId, stub)
            memo[id(value)] = clone
            stub.values[(kind, value._moId)] = {key: convert(item) for key, item in vars(value).items() if not key.startswith("_")}
            return clone
        if isinstance(value, NS):
            clone = data()
            memo[id(value)] = clone
            for key, item in vars(value).items():
                setattr(clone, key, convert(item))
            return clone
        if isinstance(value, list):
            clone = []
            memo[id(value)] = clone
            clone.extend(convert(item) for item in value)
            return clone
        if isinstance(value, fixture.FakeVirtualDisk):
            clone = vim.vm.device.VirtualDisk()
            memo[id(value)] = clone
            for key, item in vars(value).items():
                object.__setattr__(clone, key, convert(item))
            return clone
        return value
    for kind, values in [(vim.ClusterComputeResource, clusters), (vim.HostSystem, hosts), (vim.Datastore, stores), (vim.VirtualMachine, vms)]:
        stub.inventory[kind] = [convert(obj) for obj in values]
    root = vim.Folder("synthetic-root", stub)
    stub.values[(vim.Folder, "synthetic-root")] = {"name": "root", "parent": None}
    stub.content = data(rootFolder=root, about=data(instanceUuid="synthetic-instance-uuid", version="8.0.3", build="synthetic"),
                        viewManager=vim.view.ViewManager("synthetic-views", stub),
                        propertyCollector=vmodl.query.PropertyCollector("synthetic-properties", stub), perfManager=None)
    connected = vim.ServiceInstance("synthetic-service", stub)
    collector = module.PyVmomiCollector("offline.invalid", "synthetic-user", "synthetic-placeholder", ssl_verify=True)
    collector._smart_connect = lambda *_: connected
    collector._host_license_assignments = lambda *_: {}
    collector._role_permission_inheritance_issues = lambda *_: []
    collector._collect_vsan_inventory = lambda *_: {"status": "not_applicable", "clusters": {}}
    collector._rest_storage_policy_compliance = lambda *_: {"collection_status": "not_applicable", "disks": {},
        "source": "offline synthetic frozen REST storage policy fixture"}
    collector._vcenter_object = lambda *_args, **_kwargs: {"object_type": "vCenter", "object_key": "synthetic-instance-uuid", "object_name": "offline.invalid", "properties": {"connected": True}}
    collector._cluster_object = lambda obj, _perf: {"object_type": "ClusterComputeResource", "object_key": obj._moId,
                                                  "object_name": obj.name, "properties": {"host_count": len(obj.host)}}
    cancel = {"value": False}
    collector.cancel_requested = lambda: cancel["value"]
    def smart_connect(*_args):
        if cancel_after_connect:
            cancel["value"] = True
        return connected
    collector._smart_connect = smart_connect
    if audit_fail:
        def fail_audit(*_args):
            raise RuntimeError("offline synthetic audit attachment failure")
        collector._capture_property_snapshot_audit = fail_audit
    stages = []
    def progress(stage, percent):
        stages.append((stage, percent))
        if cancel_at_vm and stage == "building_vm_objects":
            cancel["value"] = True
    run = RunContext(run_id="frozen-full-sdk", customer_id="synthetic-customer", site_id="synthetic-site",
                     vcenter_id="synthetic-vcenter", db_path=BASE / "tests/not-opened.db")
    captured_scopes, disconnected = [], []
    real_begin = snapshot_module.begin_scope
    def begin(*args, **kwargs):
        snapshot = real_begin(*args, **kwargs)
        captured_scopes.append(snapshot)
        return snapshot
    network_attempts = []
    def deny_network(*_args, **_kwargs):
        network_attempts.append("denied")
        raise AssertionError("offline synthetic fixture attempted a network call")
    raised_error = None
    with patch("pyVim.connect.Disconnect", lambda instance: disconnected.append(instance)), patch.object(snapshot_module, "begin_scope", begin), patch.object(module, "datetime", FixedDatetime), patch("urllib.request.urlopen", deny_network), patch("socket.create_connection", deny_network):
        try:
            raw = collector.collect(run, CollectionPlan(), progress)
        except RuntimeError as exc:
            if not audit_fail:
                raise
            raised_error = {"type": type(exc).__name__, "message": str(exc)}
            raw = {"objects": [], "collection_status": "raised"}
    metadata = []
    for obj in raw["objects"]:
        observation = obj.get("properties", {}).pop("sdk_property_observations", None)
        if observation:
            metadata.append({"object_type": obj["object_type"], "object_key": obj["object_key"], **observation})
    return raw, {"calls": dict(stub.calls), "network_attempt_count": len(network_attempts), "raised_error": raised_error, "disconnect_original_connected_instance": disconnected == [connected],
                 "scope_created": bool(captured_scopes), "scope_closed": all(s.counters["closed"] for s in captured_scopes),
                 "scope_cache_empty": all(s.counters["cached_properties"] == 0 for s in captured_scopes),
                 "object_observations": metadata, "snapshot_audit": getattr(collector, "_property_snapshot_audit", None),
                 "stages": stages, "service_instance_cleared": collector._service_instance is None,
                 "rest_cache_cleared": collector._rest_session_id is None and collector._rest_policy_cache == {} and collector._rest_policy_names == {}}


def run_full_sdk(output_dir=None):
    import vstacklens.collection.pyvmomi_collector as current
    before = load_module("vstacklens.collection._vlp22_full_before", BACKUP)
    original, before_audit = collect_full_sdk(before)
    optimized, after_audit = collect_full_sdk(current)
    differences = diff(original, optimized)
    before_rules, after_rules = execute_rules(original), execute_rules(optimized)
    differences.extend(diff(before_rules, after_rules, "$.rules"))
    cancelled, cancelled_audit = collect_full_sdk(current, cancel_at_vm=True)
    immediately_cancelled, immediately_cancelled_audit = collect_full_sdk(current, cancel_after_connect=True)
    audit_failure_raw, audit_failure = collect_full_sdk(current, audit_fail=True)
    report = {"input_kind": "offline_synthetic_real_SDK_managed_objects", "response_replay": False,
              "before_sha256": sha(BACKUP), "after_sha256": sha(Path(current.__file__)),
              "ignored_metadata_declared_before_comparison": ["objects[].properties.sdk_property_observations"],
              "metadata_reason": "new actual read provenance audited separately; observation acquisition times are not compared as frozen values",
              "original": before_audit, "optimized": after_audit, "cancelled": cancelled_audit,
              "cancelled_immediately_after_connect": immediately_cancelled_audit,
              "audit_attachment_failure": audit_failure,
              "objects_compared": len(original["objects"]), "raw_leaves_compared": leaf_count(original),
              "rule_results_compared": len(before_rules), "rule_evidence_leaves_compared": leaf_count(before_rules),
              "differences": differences, "difference_count": len(differences), "cancelled_status": cancelled["collection_status"],
              "limits": ["vCenter-global, cluster summary, license, vSAN and REST policy service responses are declared frozen stubs; ordinary host/store/VM mappers and complete collect lifecycle execute.",
                         "No real network call is made. QueryPerf remains separately tested for window/minimum samples."]}
    report["passed"] = (not differences and before_audit["network_attempt_count"] == after_audit["network_attempt_count"] == cancelled_audit["network_attempt_count"] == immediately_cancelled_audit["network_attempt_count"] == audit_failure["network_attempt_count"] == 0
                        and after_audit["scope_created"] and after_audit["scope_closed"]
                        and after_audit["scope_cache_empty"] and after_audit["disconnect_original_connected_instance"]
                        and cancelled["collection_status"] == "cancelled" and cancelled_audit["scope_closed"]
                        and cancelled_audit["disconnect_original_connected_instance"]
                        and immediately_cancelled["collection_status"] == "cancelled"
                        and immediately_cancelled_audit["scope_closed"] and immediately_cancelled_audit["disconnect_original_connected_instance"]
                        and audit_failure_raw["collection_status"] == "raised" and audit_failure["scope_closed"]
                        and audit_failure["disconnect_original_connected_instance"])
    if output_dir:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        (Path(output_dir) / "full-sdk-frozen-accuracy.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf8")
    return report
