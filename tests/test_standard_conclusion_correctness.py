from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from pyVmomi import VmomiSupport, vim

from vstacklens.collection.collection_plan import CollectionPlan
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector, _PerformanceSampler
from vstacklens.core.context import RunContext
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.reports.customer_caliber import calculate
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator


RULEPACK = Path(__file__).resolve().parents[1] / "rulepacks" / "builtin-vsphere-v1"


def evaluate(tmp_path, objects, *rule_ids):
    rules = [
        SchemaValidator().validate_rule(raw)
        for raw in RulePackLoader().load_raw(RULEPACK)
        if raw["rule_id"] in rule_ids
    ]
    assert {rule.rule_id for rule in rules} == set(rule_ids)
    run = RunContext("run", "customer", "site", "vc-1", tmp_path / "fake.db")
    inventory = InventoryNormalizer().normalize({"objects": objects})
    return RuleExecutor().execute(run, inventory, rules)


def asset(kind, key, **properties):
    return {"object_type": kind, "object_key": key, "object_name": key, "properties": properties}


def test_standard_collection_keeps_inventory_when_vcenter_sections_fail(monkeypatch, tmp_path):
    class UnreadableTask:
        @property
        def info(self):
            raise KeyError("ContentLibrary")

    def denied(*args):
        raise PermissionError("summary denied")

    content = NS(
        about=NS(instanceUuid="vc-1", version="7.0.3", build="100"),
        rootFolder=NS(triggeredAlarmState=[]),
        taskManager=NS(recentTask=[UnreadableTask(), NS(info=NS(state="running", name="同步", entityName="库"))]),
    )
    service = NS(RetrieveContent=lambda: content)
    disconnected = []

    def connect(**kwargs):
        assert VmomiSupport.GetWsdlType("urn:vim25", "ContentLibrary") is not None
        return service

    monkeypatch.setattr("pyVim.connect.SmartConnect", connect)
    monkeypatch.setattr("pyVim.connect.Disconnect", disconnected.append)
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    views = {
        vim.ClusterComputeResource: [NS(_moId="domain-1", name="集群")],
        vim.HostSystem: [NS(_moId="host-1", name="esxi.invalid")],
        vim.VirtualMachine: [NS(_moId="vm-1", name="虚拟机")],
    }
    monkeypatch.setattr(collector, "_collect_view", lambda content, kind, mapper: views.get(kind, []))
    monkeypatch.setattr(collector, "_collect_vsan_inventory", lambda *args: {})
    monkeypatch.setattr(collector, "_vcenter_admin_principals", denied)
    monkeypatch.setattr(collector, "_role_permission_inheritance_issues", denied)
    monkeypatch.setattr(collector, "_certificate_days_remaining", denied)
    monkeypatch.setattr(collector, "_vm_object", lambda vm, *args: {"object_type": "VirtualMachine", "object_key": vm._moId})
    run = RunContext("run", "customer", "site", "vc-1", tmp_path / "fake.db")

    result = collector.collect(run, CollectionPlan())

    assert disconnected == [service]
    assert result["collection_status"] == "degraded"
    assert [item["object_type"] for item in result["objects"]] == ["vCenter", "ClusterComputeResource", "HostSystem", "VirtualMachine"]
    props = result["objects"][0]["properties"]
    assert props["version"] == "7.0.3"
    assert props["task_backlog_count"] == 1 and props["task_backlog_unread_count"] == 1
    assert props["task_backlog_items"] == [{"name": "同步", "state": "running", "entity": "库"}]
    backlog, = evaluate(tmp_path, [result["objects"][0]], "VSL-VC-015")
    assert backlog["result_status"] == "unavailable" and backlog["risk_level"] is None
    assert props["vcenter_admin_account_count"] is None
    assert props["certificate_days_remaining"] is None
    assert props["role_permission_inheritance_issue_count"] is None
    assert any("该条任务无法解析" in warning["context"] for warning in result["collection_warnings"])


def test_missing_config_stays_unknown_and_observed_empty_config_is_evaluated(tmp_path, monkeypatch):
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    monkeypatch.setattr(collector, "_host_certificate_info", lambda host: {})
    host = NS(_moId="host-1", name="主机", runtime=NS(connectionState="connected"))
    cluster = NS(_moId="domain-1", name="集群")
    host_object = collector._host_object(host)
    cluster_object = collector._cluster_object(cluster)
    assert all(host_object["properties"][key] is None for key in ("ssh_running", "esxi_shell_running", "ntp_server_count"))
    assert all(cluster_object["properties"][key] is None for key in (
        "ha_enabled", "admission_control_enabled", "drs_enabled", "host_version_distinct_count", "maintenance_host_count",
    ))
    ids = ("VSL-HOST-002", "VSL-HOST-003", "VSL-CL-001", "VSL-CL-003")
    results = evaluate(tmp_path, [host_object, cluster_object], *ids)
    assert all(row["result_status"] == "unavailable" and row["risk_level"] is None for row in results)

    host.config = NS(service=NS(service=[]), dateTimeInfo=NS(ntpConfig=NS(server=[])))
    cluster.configurationEx = NS(dasConfig=NS(enabled=False), drsConfig=NS(enabled=False))
    results = evaluate(tmp_path, [collector._host_object(host), collector._cluster_object(cluster)], *ids)
    assert {row["rule_id"]: row["result_status"] for row in results} == {
        "VSL-HOST-002": "passed", "VSL-HOST-003": "failed", "VSL-CL-001": "failed", "VSL-CL-003": "failed",
    }
    host.config.service.service = [NS(key="TSM-SSH")]
    assert collector._host_object(host)["properties"]["ssh_running"] is None


@pytest.mark.parametrize("state,expected", [("disconnected", "not_applicable"), ("notResponding", "not_applicable"), (None, "unavailable")])
def test_non_connected_host_has_no_configuration_findings(tmp_path, state, expected):
    target = asset("HostSystem", "host-1", connection_state=state, ssh_running=True, ntp_server_count=0, lockdown_mode="disabled")
    results = evaluate(tmp_path, [target], "VSL-HOST-002", "VSL-HOST-003", "VSL-HOST-004")
    assert {row["rule_id"]: row["result_status"] for row in results} == {
        "VSL-HOST-002": expected, "VSL-HOST-003": "unavailable", "VSL-HOST-004": expected,
    }
    assert all(row["risk_level"] is None for row in results)


def test_unread_datastore_and_guest_values_are_not_zero_or_false():
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    datastore = NS(_moId="datastore-1", summary=NS(name="存储", type="VMFS"))
    vm = NS(_moId="vm-1", name="虚拟机")
    ds_props = collector._datastore_object(datastore)["properties"]
    vm_props = collector._vm_object(vm, vim)["properties"]
    assert all(ds_props[key] is None for key in ("used_percent", "accessible", "attached_host_count", "datastore_is_local"))
    assert all(vm_props[key] is None for key in ("tools_running", "tools_outdated", "iso_mounted", "power_state"))


def test_cpu_ready_uses_only_aggregate_samples_and_divides_by_vcpus(tmp_path):
    class Manager:
        perfCounter = [NS(key=1, groupInfo=NS(key="cpu"), nameInfo=NS(key="ready"), rollupType="summation")]

        def QueryPerf(self, *, querySpec):
            spec, = querySpec
            assert spec.metricId[0].instance == ""
            self.calls += 1
            return [NS(
                sampleInfo=[NS(timestamp=spec.endTime - timedelta(minutes=i * 5), interval=300) for i in range(1, 4)],
                value=[
                    NS(id=NS(counterId=1, instance=""), value=[30000] * 3),
                    NS(id=NS(counterId=1, instance="0"), value=[120000] * 3),
                ],
            )]

    manager = Manager()
    manager.calls = 0
    vm = vim.VirtualMachine("vm-1")
    sampler = _PerformanceSampler(NS(perfManager=manager), CollectionPlan())
    assert sampler.metric(vm, "cpu_ready_percent", vcpu_count=8) == 1.25
    assert sampler.metric(vm, "cpu_ready_percent", vcpu_count=1) == 10
    assert sampler.metric(vm, "cpu_ready_percent", vcpu_count=None) is None
    assert sampler.metric(vm, "cpu_ready_percent", vcpu_count=0) is None
    assert manager.calls == 2

    objects = [
        asset("VirtualMachine", "vm-8", is_template=False, power_state="poweredOn", cpu_ready_percent=1.25, vcpu_count=8),
        asset("VirtualMachine", "vm-1", is_template=False, power_state="poweredOn", cpu_ready_percent=6.2, vcpu_count=1),
        asset("VirtualMachine", "vm-unknown", is_template=False, power_state="poweredOn", cpu_ready_percent=10, vcpu_count=None),
    ]
    passed, failed, missing = evaluate(tmp_path, objects, "VSL-VM-004")
    assert passed["result_status"] == "passed"
    assert failed["risk_level"] == "P2"
    assert "平均每个 vCPU 就绪 6.2%" in failed["evidence"]["evidence_summary_zh"]
    assert missing["result_status"] == "unavailable" and missing["risk_level"] is None


@pytest.mark.parametrize("version,collected,status,grade", [
    ("6.0.0", "2020-03-13", "failed", "P2"),
    ("6.5", "2026-11-07", "failed", "P2"),
    ("7.0.3", "2025-10-02", "failed", "P3"),
    ("7.0.3", "2026-11-07", "failed", "P2"),
    ("8.0 U3", "2026-10-11", "failed", "P3"),
    ("8.0.3", "2026-10-10", "passed", None),
    ("9.0", "2026-11-07", "failed", "P3"),
    ("9.0.2-0101.24813472", "2027-09-18", "failed", "P2"),
    ("9.1", "2026-11-07", "unavailable", None),
    ("8.0.3", None, "unavailable", None),
])
def test_vcenter_lifecycle_uses_observation_date(tmp_path, version, collected, status, grade):
    target = asset("vCenter", "vc-1", version=version, lifecycle_collection_date=collected)
    result, = evaluate(tmp_path, [target], "VSL-VC-002")
    assert (result["result_status"], result["risk_level"]) == (status, grade)
    evidence = result["evidence"]
    summary = evidence["evidence_summary_zh"]
    assert "距采集日" not in summary
    if version == "7.0.3" and grade == "P2":
        assert "vCenter 7.0 已于 2025-10-02 结束一般支持" in summary
        assert evidence["recommended_action_zh"] == "建议核对兼容性，规划升级到仍在一般支持期的版本。"
    if version == "9.0":
        assert "将于 2027-09-17 结束一般支持，距本次巡检不足一年" in summary
    if version == "8.0 U3":
        assert "距本次巡检正好一年" in summary
    if status == "passed":
        assert "距本次巡检超过一年" in summary


@pytest.mark.parametrize("early_target,expected", [(True, "9.0"), (False, "9.1")])
def test_lifecycle_recommends_lowest_later_version_with_more_than_one_year(tmp_path, early_target, expected):
    raw = next(rule for rule in RulePackLoader().load_raw(RULEPACK) if rule["rule_id"] == "VSL-VC-002")
    releases = raw["parameters"]["lifecycle_releases"]["default"]
    releases.update({
        "6.7": {"general_support_end": "2031-12-31"},
        "8.0": {"general_support_end": "2027-11-07"},
        "9.10": {"general_support_end": "2031-12-31"},
        "9.1": {"general_support_end": "2030-12-31"},
    })
    if early_target:
        releases["9.0"] = {"general_support_end": "2028-10-11"}
    rule = SchemaValidator().validate_rule(raw)
    run = RunContext("run", "customer", "site", "vc-1", tmp_path / "fake.db")
    target = asset("vCenter", "vc-1", version="7.0.3", lifecycle_collection_date="2026-11-07")
    inventory = InventoryNormalizer().normalize({"objects": [target]})
    result, = RuleExecutor().execute(run, inventory, [rule])
    assert result["evidence"]["recommended_action_zh"] == f"建议核对兼容性，规划升级到 {expected}。"


def test_esxi_lifecycle_groups_versions_and_has_customer_category(tmp_path):
    hosts = [asset("HostSystem", f"主机-{index}", esxi_version=version, lifecycle_collection_date="2026-11-07")
             for index, version in enumerate(("7.0.2", "7.0.3", "8.0.3", None), start=1)]
    results = evaluate(tmp_path, hosts, "VSL-HOST-027")
    assert len(results) == 3
    versions = {row["evidence"]["observed_detail"]["lifecycle_version"]: row for row in results}
    assert versions[None]["result_status"] == "unavailable"
    assert versions["8.0"]["risk_level"] == "P3"
    result = versions["7.0"]
    assert result["risk_level"] == "P2"
    assert result["evidence"]["observed_detail"]["lifecycle_host_count"] == 2
    assert result["evidence"]["affected_components"] == ["主机-1", "主机-2"]
    assert "ESXi 7.0（2 台主机）已于 2025-10-02 结束一般支持" in result["evidence"]["evidence_summary_zh"]
    host9 = asset("HostSystem", "主机-9", esxi_version="9.0.2.0", lifecycle_collection_date="2026-11-07")
    esxi9, = evaluate(tmp_path, [host9], "VSL-HOST-027")
    assert esxi9["risk_level"] == "P3"
    assert esxi9["evidence"]["observed_detail"]["general_support_end"] == "2027-09-17"
    category, = calculate([result])["categories"]
    assert category["category_id"] == "HOST-LIFECYCLE"


@pytest.mark.parametrize("partial", [False, True])
def test_collection_reads_alarms_once_and_reuses_deduplicated_rows(tmp_path, monkeypatch, partial):
    class RootFolder:
        reads = 0

        @property
        def triggeredAlarmState(self):
            self.reads += 1
            return states

    class Datastore:
        _moId = "datastore-1"
        name = "存储一"
        summary = NS(name=name, type="nfs", capacity=100, freeSpace=80, accessible=True)
        host = []

        @property
        def triggeredAlarmState(self):
            raise AssertionError("each entity must not be queried for alarms")

    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    datastore = Datastore()
    empty_datastore = Datastore()
    empty_datastore._moId = "datastore-3"
    other_datastore = NS(_moId="datastore-2", name=datastore.name)
    rule_a = NS(_moId="alarm-1", info=NS(name="同名告警"))
    rule_b = NS(_moId="alarm-2", info=NS(name="同名告警"))
    red = NS(alarm=rule_a, entity=datastore, overallStatus="red")
    yellow = NS(alarm=rule_b, entity=datastore, overallStatus="yellow", acknowledged=False)
    other_red = NS(alarm=rule_a, entity=other_datastore, overallStatus="red")
    acknowledged = NS(alarm=NS(_moId="alarm-3"), entity=datastore, overallStatus="red", acknowledged=True)
    states = [red, red, yellow, yellow, other_red, acknowledged]
    if partial:
        states.extend([NS(alarm=rule_a, entity=datastore, overallStatus="unknown"), NS(overallStatus="red")])
    root = RootFolder()
    content = NS(about=NS(instanceUuid="vc-1"), rootFolder=root)
    service = NS(RetrieveContent=lambda: content)

    monkeypatch.setattr("pyVim.connect.SmartConnect", lambda **kwargs: service)
    monkeypatch.setattr("pyVim.connect.Disconnect", lambda service: None)
    datastores = [datastore, empty_datastore]
    monkeypatch.setattr(collector, "_collect_view", lambda content, kind, mapper: datastores if kind is vim.Datastore else [])
    monkeypatch.setattr(collector, "_collect_vsan_inventory", lambda *args: {})
    monkeypatch.setattr(collector, "_certificate_days_remaining", lambda: None)
    run = RunContext("run", "customer", "site", "vc-1", tmp_path / "fake.db")
    result = collector.collect(run, CollectionPlan())
    vcenter, storage, empty_storage = result["objects"]
    props = vcenter["properties"]
    assert root.reads == 1
    assert props["red_alarm_count"] == len(props["active_red_alarms"]) == 2
    assert props["yellow_alarm_count"] == len(props["active_yellow_alarms"]) == 1
    assert storage["properties"]["alarm_count"] == 2
    assert empty_storage["properties"]["alarm_count"] == (None if partial else 0)
    assert props["alarm_unread_count"] == (2 if partial else 0)
    assert props["alarm_detail_collection_status"] == ("partial" if partial else "collected")
    assert {row["entity_id"] for row in props["active_red_alarms"]} == {"datastore-1", "datastore-2"}
    assert all(row["acknowledged"] is False for row in props["active_red_alarms"] + props["active_yellow_alarms"])

    results = evaluate(tmp_path, [vcenter], "VSL-VC-004", "VSL-VC-016")
    assert {item["rule_id"]: item["risk_level"] for item in results} == {"VSL-VC-004": "P2", "VSL-VC-016": "P3"}
    categories = {item["category_id"] for item in calculate(results)["categories"]}
    assert categories == {"VC-ALARMS", "VC-YELLOW-ALARMS"}
    summaries = [item["evidence"]["evidence_summary_zh"] for item in results]
    assert any("vCenter 当前有 2 条红色活动告警" in summary for summary in summaries)
    assert any("vCenter 当前有 1 条黄色活动告警" in summary for summary in summaries)
    if partial:
        assert all("另有 2 条告警无法读取" in item["evidence"]["evidence_summary_zh"] for item in results)


@pytest.mark.parametrize("color,failed_id", [("red", "VSL-VC-004"), ("yellow", "VSL-VC-016"), (None, None)])
def test_partial_alarm_snapshot_only_decides_colors_with_observed_alarms(tmp_path, monkeypatch, color, failed_id):
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    monkeypatch.setattr(collector, "_certificate_days_remaining", lambda: None)
    states = [NS(overallStatus="red")]
    if color:
        states.append(NS(overallStatus=color, alarm=NS(_moId="alarm-1"), entity=NS(_moId="vm-1")))
    content = NS(rootFolder=NS(triggeredAlarmState=states))
    vcenter = collector._vcenter_object(content, collector._read_active_alarm_rows(content))
    assert vcenter["properties"]["alarm_unread_count"] == 1
    assert vcenter["properties"]["alarm_detail_collection_status"] == "partial"
    results = evaluate(tmp_path, [vcenter], "VSL-VC-004", "VSL-VC-016")
    for result in results:
        if result["rule_id"] == failed_id:
            assert result["result_status"] == "failed"
            assert "另有 1 条告警无法读取" in result["evidence"]["evidence_summary_zh"]
        else:
            assert result["result_status"] == "unavailable" and result["risk_level"] is None


@pytest.mark.parametrize("known,partial,status,grade", [
    (21, True, "failed", "P3"), (20, True, "unavailable", None), (0, True, "unavailable", None),
    (20, False, "passed", None),
])
def test_task_backlog_partial_observations_preserve_confirmed_findings(tmp_path, monkeypatch, known, partial, status, grade):
    class BrokenTask:
        @property
        def info(self):
            raise KeyError("ContentLibrary")

    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    monkeypatch.setattr(collector, "_certificate_days_remaining", lambda: None)
    tasks = [NS(info=NS(state="running", name=f"任务-{index}")) for index in range(known)]
    if partial:
        tasks.insert(0, BrokenTask())
    content = NS(taskManager=NS(recentTask=tasks), rootFolder=NS(triggeredAlarmState=[]))
    vcenter = collector._vcenter_object(content, collector._read_active_alarm_rows(content))
    assert vcenter["properties"]["task_backlog_count"] == known
    assert vcenter["properties"]["task_backlog_unread_count"] == int(partial)
    result, = evaluate(tmp_path, [vcenter], "VSL-VC-015")
    assert (result["result_status"], result["risk_level"]) == (status, grade)
    assert all(item["state"] == "运行中" for item in result["evidence"]["observed_detail"]["task_backlog_items"])
    if partial:
        assert "另有 1 条任务无法读取" in result["evidence"]["evidence_summary_zh"]
        assert "另有 1 条任务无法读取" in result["evidence"]["fault_detail"]


def test_customer_alarm_names_and_display_labels_preserve_raw_rows():
    from report_document_checks import forbidden_hits
    from vstacklens.reports.context_builder import ReportContextBuilder

    rule = next(rule for rule in RulePackLoader().load_raw(RULEPACK) if rule["rule_id"] == "VSL-VC-016")
    fields = rule["report_fields"]
    assert fields["title_zh"] == fields["finding_title_zh"] == "vCenter 存在黄色活动告警"
    assert fields["check_name_zh"] == "vCenter 黄色活动告警"
    assert all(not forbidden_hits(value) for value in (*fields.values(), *rule["remediation"]["steps_zh"]))
    assert forbidden_hits("黄色未确认告警") == ["未确认"]
    alarms = {"active_red_alarms": [{"alarm_name": "客户告警", "acknowledged": False, "status": "红色"}]}
    projected = ReportContextBuilder._customer_alarm_details(alarms)
    assert projected["active_red_alarms"] == [{"alarm_name": "客户告警", "acknowledged": "待处理", "status": "红色"}]
    assert alarms["active_red_alarms"][0]["acknowledged"] is False


def test_unreadable_root_alarms_leave_both_rules_unavailable(tmp_path, monkeypatch):
    class RootFolder:
        @property
        def triggeredAlarmState(self):
            raise PermissionError("denied")

    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    monkeypatch.setattr(collector, "_certificate_days_remaining", lambda: None)
    content = NS(rootFolder=RootFolder())
    vcenter = collector._vcenter_object(content, collector._read_active_alarm_rows(content))
    assert vcenter["properties"]["active_red_alarms"] is None
    assert vcenter["properties"]["active_yellow_alarms"] is None
    assert vcenter["properties"]["alarm_detail_collection_status"] == "unavailable"
    results = evaluate(tmp_path, [vcenter], "VSL-VC-004", "VSL-VC-016")
    assert all(item["result_status"] == "unavailable" and item["risk_level"] is None for item in results)


@pytest.mark.parametrize("high,grade", [(60, "P1"), (25, "P2")])
def test_datastore_latency_batches_realtime_samples_by_host_and_instance(tmp_path, high, grade):
    vmfs_uuid = "6231fbe2-0123a890-dedd-b01234567890"
    nfs_uuid = "8ecbad1f-3a3e5c47"

    class Manager:
        perfCounter = [NS(key=key, groupInfo=NS(key="datastore"), nameInfo=NS(key=name), rollupType="average")
                       for key, name in [(1, "totalReadLatency"), (2, "totalWriteLatency")]]

        def __init__(self):
            self.calls = []

        def QueryPerf(self, *, querySpec):
            spec, = querySpec
            self.calls.append(spec)
            assert isinstance(spec.entity, vim.HostSystem)
            assert spec.intervalId == 20
            assert {item.instance for item in spec.metricId} == {"*"}
            assert {item.counterId for item in spec.metricId} == {1, 2}
            host = spec.entity._moId
            vmfs_samples = 44 if host == "host-5" else 45
            nfs_samples = 44 if host == "host-2" else 45
            return [NS(
                sampleInfo=[NS(timestamp=spec.endTime - timedelta(seconds=20 * index), interval=20) for index in range(45)],
                value=[
                    NS(id=NS(counterId=1, instance=vmfs_uuid), value=[10] * 45),
                    NS(id=NS(counterId=2, instance=vmfs_uuid), value=[high if host == "host-2" else 15] * vmfs_samples),
                    NS(id=NS(counterId=1, instance=nfs_uuid), value=[5] * 45),
                    NS(id=NS(counterId=2, instance=nfs_uuid), value=[6] * nfs_samples),
                    NS(id=NS(counterId=2, instance="unrelated"), value=[999] * 45),
                ],
            )]

    class HostStub:
        def InvokeAccessor(self, entity, prop):
            if prop.name == "runtime":
                return NS(connectionState="disconnected" if entity._moId == "host-3" else "connected")
            return entity._moId

    manager = Manager()
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    sampler = _PerformanceSampler(NS(perfManager=manager), CollectionPlan())
    mounts = [
        NS(key=vim.HostSystem(f"host-{i}", HostStub()), mountInfo=NS(mounted=i != 4, path=f"/vmfs/volumes/{nfs_uuid}"))
        for i in range(1, 6)
    ]
    datastore = NS(info=NS(vmfs=NS(uuid=vmfs_uuid), url=f"ds:///vmfs/volumes/{nfs_uuid}/"))
    vmfs = collector._datastore_latency(datastore, NS(type="vmfs"), [mounts[0], *mounts], sampler)
    assert vmfs == {
        "latency_avg_ms": high, "latency_host_name": "host-2", "latency_operation": "写入",
        "latency_unread_host_count": 1, "latency_disconnected_host_count": 1,
    }

    nfs_summary = NS(type="nfs", url=f"ds:///vmfs/volumes/{nfs_uuid}/")
    nfs = collector._datastore_latency(NS(), nfs_summary, mounts[:3], sampler)
    assert nfs["latency_avg_ms"] == 6 and nfs["latency_unread_host_count"] == 1
    complete = collector._datastore_latency(NS(), nfs_summary, [mounts[0], mounts[2]], sampler)
    assert complete["latency_avg_ms"] == 6 and complete["latency_unread_host_count"] == 0
    assert complete["latency_disconnected_host_count"] == 1
    disconnected = collector._datastore_latency(NS(), nfs_summary, [mounts[2]], sampler)
    assert disconnected["latency_all_hosts_disconnected"] is True
    assert collector._datastore_latency(NS(), NS(type="vsan", url=nfs_summary.url), mounts, sampler) == {}
    assert collector._datastore_instance_from_path("ds:///vmfs/volumes/显示名称") is None
    assert [spec.entity._moId for spec in manager.calls] == ["host-1", "host-2", "host-5"]
    assert len({spec.endTime for spec in manager.calls}) == 1
    assert manager.calls[0].endTime - manager.calls[0].startTime == timedelta(hours=1)

    objects = [
        asset("Datastore", "存储一", **vmfs), asset("Datastore", "存储二", **nfs),
        asset("Datastore", "存储三", **complete), asset("Datastore", "存储四"),
        asset("Datastore", "存储五", **disconnected),
    ]
    failed, missing, passed, no_samples, inapplicable = evaluate(tmp_path, objects, "VSL-DS-003")
    assert (failed["result_status"], failed["risk_level"]) == ("failed", grade)
    evidence = failed["evidence"]["evidence_summary_zh"]
    assert "最近 60 分钟实时数据的平均值" in evidence and "host-2 的写入" in evidence
    assert "另有 1 台挂载主机未取得数据" in evidence and "另有 1 台主机未连接，未计入" in evidence
    assert missing["result_status"] == "unavailable" and missing["risk_level"] is None
    assert no_samples["result_status"] == "unavailable" and no_samples["risk_level"] is None
    assert passed["result_status"] == "passed" and passed["risk_level"] is None
    assert inapplicable["result_status"] == "not_applicable" and inapplicable["risk_level"] is None
    assert "均未连接，本次不适用" in inapplicable["evidence"]["evidence_summary_zh"]
    category, = calculate([failed])["categories"]
    assert category["category_id"] == "DS-LATENCY"


@pytest.mark.parametrize("name,extension,managed_type,product,vendor,expected", [
    ("vCLS (1)", None, None, None, None, True),
    ("vCLS-4c4c4544", "VirtualCenter", "vcls-entity", None, None, True),
    ("改名集群服务", "VirtualCenter", "vcls-entity", None, None, True),
    ("vCLS-旧式", "com.example.business", "vm", None, None, False),
    ("vCLS (1) backup", None, None, None, None, False),
    ("集群代理", "com.vmware.vim.eam", "cluster-agent", None, None, True),
    ("VKS 节点", "com.vmware.vcenter.wcp", "VirtualMachine", None, None, True),
    ("网络节点", "com.vmware.nsx.management.nsxt", None, None, None, True),
    ("边缘节点", None, None, "NSX Edge", "VMware Inc.", True),
    ("NSX-manager", None, None, "nsx-unified-appliance", "VMware, Inc", True),
    ("NSX 应用", None, None, "nsx-unified-appliance", "other company", False),
    ("AVI-controller", None, None, "Avi Cloud Controller", "Avi Networks, Inc.", True),
    ("负载均衡节点", None, None, "Avi Service Engine", "Avi Networks, Inc.", True),
    ("AVI-controller", None, None, "Avi Cloud Controller", "other company", False),
    ("管理节点", None, None, "VMware vCenter Server Appliance", "VMware", False),
])
def test_system_vm_matches_known_identity_and_always_falls_back_for_vcls(name, extension, managed_type, product, vendor, expected):
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    config = NS(
        managedBy=NS(extensionKey=extension, type=managed_type) if extension else None,
        vAppConfig=NS(product=[NS(name=product, vendor=vendor)]) if product else None,
    )
    vm = NS(_moId="vm-1", name=name, config=config)
    assert collector._vm_object(vm, vim)["properties"]["is_system_vm"] is expected


def test_vcenter_appliance_matches_guest_identity_once_per_collection(monkeypatch, tmp_path):
    queries = []

    def query_options(*, name):
        queries.append(name)
        return [NS(key=name, value="vcsa.lab.invalid")]

    content = NS(
        about=NS(instanceUuid="vc-1", apiType="VirtualCenter"),
        rootFolder=NS(triggeredAlarmState=[]),
        setting=NS(QueryOptions=query_options),
    )
    service = NS(RetrieveContent=lambda: content)
    monkeypatch.setattr("pyVim.connect.SmartConnect", lambda **kwargs: service)
    monkeypatch.setattr("pyVim.connect.Disconnect", lambda service: None)
    collector = PyVmomiCollector("192.0.2.1", "fake", "fake-password")
    vms = [
        NS(_moId="vm-ip", name="改名管理节点", guest=NS(ipAddress="192.0.2.1")),
        NS(_moId="vm-fqdn", name="另一个改名管理节点", guest=NS(hostName="VCSA.LAB.INVALID.")),
        NS(_moId="vm-name-only", name="VCSA", guest=None),
        NS(_moId="vm-different-guest", name="VCSA", guest=NS(hostName="vcsa.other.invalid")),
    ]
    monkeypatch.setattr(collector, "_collect_view", lambda content, kind, mapper: vms if kind is vim.VirtualMachine else [])
    monkeypatch.setattr(collector, "_collect_vsan_inventory", lambda *args: {})
    monkeypatch.setattr(collector, "_certificate_days_remaining", lambda: None)
    run = RunContext("run", "customer", "site", "vc-1", tmp_path / "fake.db")

    inventory = collector.collect(run, CollectionPlan())["objects"]

    assert queries == ["VirtualCenter.FQDN"]
    assert {row["object_key"]: row["properties"]["is_system_vm"] for row in inventory if row["object_type"] == "VirtualMachine"} == {
        "vm-ip": True, "vm-fqdn": True, "vm-name-only": False, "vm-different-guest": False,
    }
    assert collector._read_vcenter_guest_addresses(content, NS(apiType="HostAgent")) == set()


def test_system_vm_exemptions_and_powered_on_host_allocation(tmp_path, monkeypatch):
    collector = PyVmomiCollector("vc.invalid", "fake", "fake-password")
    monkeypatch.setattr(collector, "_host_certificate_info", lambda host: {})

    def vm(name, power="poweredOn", template=False, cpu=8, memory=4096):
        return NS(name=name, runtime=NS(powerState=power), config=NS(template=template, hardware=NS(numCPU=cpu, memoryMB=memory)))

    host = NS(
        _moId="host-1", name="主机一", runtime=NS(connectionState="connected"),
        hardware=NS(cpuInfo=NS(numCpuCores=8), memorySize=16 * 1024**3),
        vm=[vm("业务"), vm("已关机", "poweredOff", cpu=80), vm("模板", template=True, cpu=80), vm("vCLS (1)", cpu=80)],
    )
    host_obj = collector._host_object(host)
    props = host_obj["properties"]
    assert props["host_vcpu_to_pcpu_ratio"] == 11
    assert props["host_memory_allocation_ratio"] == 0.5
    result, = evaluate(tmp_path, [host_obj], "VSL-HOST-026")
    assert (result["result_status"], result["risk_level"]) == ("failed", "P3")
    assert "只统计开机、非模板的虚拟机（含系统虚拟机）。" in result["evidence"]["evidence_summary_zh"]
    host.vm.append(vm("电源状态未采集", power=None))
    missing, = evaluate(tmp_path, [collector._host_object(host)], "VSL-HOST-026")
    assert missing["result_status"] == "unavailable" and missing["risk_level"] is None
    host.vm = []
    assert collector._host_resource_allocation(host)["vcpu_to_pcpu_ratio"] == 0

    appliance = asset("VirtualMachine", "系统节点", is_system_vm=True, is_template=False, power_state="poweredOn")
    results = evaluate(tmp_path, [appliance], *(
        f"VSL-VM-{number:03d}" for number in (1, 2, 3, 7, 10, 11, 14, 18, 22, 23)
    ))
    assert len(results) == 10
    assert all(item["result_status"] == "not_applicable" and item["risk_level"] is None for item in results)
