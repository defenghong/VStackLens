from datetime import timedelta
from types import SimpleNamespace as NS

from test_deep_knowledge_rules import CLUSTER, END, HOST, fixture_dataset, history_row, record
from vstacklens.deep.contracts import DeepEntity
from vstacklens.deep.kb_analysis import evaluate_knowledge
from vstacklens.deep.kb_inventory import InventoryFacts, read_host_facts
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record
from vstacklens.deep.presence import assess_presence


DATASTORE = DeepEntity(type="Datastore", stable_id="fixture-data", display_ref="共享存储")


def test_current_state_checks_use_only_captured_values():
    host_data = read_host_facts(NS(
        runtime=NS(connectionState="connected"),
        config=NS(
            storageDevice=NS(
                scsiLun=[NS(canonicalName="naa.abc")],
                multipathInfo=NS(lun=[NS(lun="naa.abc", path=[NS(pathState="disabled"), NS(pathState="off")])]),
            ),
            network=NS(pnic=[NS(device="vmnic1", linkSpeed=None), NS(device="vmnic2", linkSpeed=NS(speedMb=1000))]),
            virtualNicManagerInfo=NS(netConfig=[NS(nicType="vsan", selectedVnic=[])]),
        ),
    ))
    dataset = fixture_dataset()
    dataset.records = [
        record(dataset, HOST, "inventory", host_data, selector={"inventory_kind": "knowledge_host"}),
        record(dataset, CLUSTER, "inventory", {"vcls_health": "Degraded"}, selector={"inventory_kind": "knowledge_cluster"}),
        record(dataset, DATASTORE, "config", {"mounts": [{"host": HOST.display_ref, "mounted": True, "accessible": True}]}),
    ]
    lookup = InventoryFacts(dataset)
    for check, target, name, expected in (
        ("device_paths_dead", HOST, "naa.abc", True),
        ("device_present", HOST, "naa.abc", True),
        ("device_present", HOST, "naa.missing", False),
        ("datastore_inaccessible", DATASTORE, "共享存储", False),
        ("vmnic_down", HOST, "vmnic1", True),
        ("vmnic_down", HOST, "vmnic2", False),
        ("vmnic_down", HOST, "vmnic9", None),
        ("host_not_connected", HOST, "", False),
        ("vsan_vmk_missing", HOST, "", True),
        ("vcls_not_healthy", CLUSTER, "", True),
    ):
        assert lookup.current_state(check, HOST, target, name)[0] is expected


def test_recent_fallback_is_inclusive_and_records_unread_state():
    stamp = END - timedelta(days=7)
    result = assess_presence("state:host_not_connected", [stamp], END)
    assert result.present is True and result.fallback_from == "state:host_not_connected"
    assert assess_presence("recent", [stamp - timedelta(seconds=1)], END).present is False
    assert assess_presence("ended", [END], END).present is False
    assert assess_presence("persistent", [], END).present is True


def test_pair_uses_datastore_mount_state_before_latest_start():
    dataset = fixture_dataset()
    mount = {"host": HOST.display_ref, "mounted": True, "accessible": True}
    dataset.records = [record(dataset, DATASTORE, "config", {"mounts": [mount]})]
    when = END - timedelta(days=20)
    events = [history_row(when, "esx.problem.vmfs.heartbeat.timedout", "datastore 共享存储")]
    events[0]["resolved_entities"].append(DATASTORE.model_dump())

    result = evaluate_knowledge(dataset, events)
    [group] = result.diagnostics["rules"]["KB-STO-005"]["groups"]
    assert group["metrics"]["unresolved"] is False
    assert group["presence"]["observed_state"] == {"mounted": True, "accessible": True}
    assert group["status"] == "recovered" and group["priority"] is None
    assert not result.findings

    mount["accessible"] = False
    result = evaluate_knowledge(dataset, events)
    assert result.findings[0].display_priority == "P1"


def test_rule_rollup_preserves_qualified_group_and_counts_distinct_incomplete_objects():
    dataset = fixture_dataset()
    devices = [
        {"driver_name": "ntg3", "driver_version": "4.1.10", "physical_nic": "vmnic0"},
        {"driver_name": "ntg3", "physical_nic": "vmnic1"},
        {"driver_name": "ntg3", "physical_nic": "vmnic1"},
        {"driver_name": "ntg3"},
    ]
    dataset.records = [record(dataset, HOST, "hardware", {"devices": devices}, rule="HARD-DEEP-002")]
    result = evaluate_knowledge(dataset, [])
    state = result.diagnostics["rules"]["KB-NET-012"]
    assert state["status"] == "observed"
    assert state["insufficient_object_count"] == state["unresolved_scope_input_count"] == 1
    assert [group["status"] for group in state["groups"]] == ["matched"]
    assert [finding.display_priority for finding in result.findings if finding.rule_id == "knowledge.net-012"] == ["P3"]

    devices.pop(0)
    result = evaluate_knowledge(dataset, [])
    state = result.diagnostics["rules"]["KB-NET-012"]
    assert state["status"] == "insufficient_data" and state["insufficient_object_count"] == 1


def test_vmkernel_rules_read_warning_mirror_without_counting_identical_line_twice():
    dataset = fixture_dataset()
    pack = load_knowledge_pack()
    stamp = END - timedelta(hours=2)
    line = f"{stamp.isoformat()} NFS volume 共享存储 performance has deteriorated. I/O latency increased from average value of 0(us) to 51000(us)"
    for category in ("vmkernel", "vmkwarning"):
        stream = LogStream(knowledge=pack, category=category)
        stream.feed(line, 10)
        assert stream.finish()["kb_log_rows"]
        dataset.records.append(log_record(HOST, category, dataset.dataset_id, END.isoformat(), stream.finish(), "fixture"))
    result = evaluate_knowledge(dataset, [])
    [group] = result.diagnostics["rules"]["KB-STO-001"]["groups"]
    assert group["metrics"]["count"] == 1 and group["priority"] is None
