from copy import deepcopy

from vstacklens.application.home_facts import attention_facts
from vstacklens.application.home_view import build_from_records


def test_enabled_vsan_selects_own_vsan_store_and_disabled_uses_exclusive_mounts():
    clusters = [
        {"object_type": "ClusterComputeResource", "object_key": name, "object_name": name,
         "properties": {"vsan_enabled": enabled}} for name, enabled in (("A", True), ("B", False))
    ]

    def store(name, kind, attach, capacity, used, *, owner=None):
        return {
            "object_type": "Datastore", "object_key": name, "object_name": name,
            "properties": {
                "datastore_type": kind, "datastore_cluster_names": attach, "vsan_cluster_names": owner or [],
                "datastore_capacity_gb": capacity, "datastore_used_gb": used,
            },
        }

    records = clusters + [
        store("owned-vsan", "vsan", ["A", "B"], 1000, 110, owner=["A"]),
        store("A-local", "VMFS", ["A"], 40, 4), store("A-nfs", "NFS", ["A"], 60, 6),
        store("B-local", "VMFS", ["B"], 100, 10), store("B-nfs", "NFS", ["B"], 400, 40),
        store("cross-nfs", "NFS", ["A", "B"], 1000, 990),
        store("ambiguous-vsan", "vsan", ["A", "B"], 2000, 1500, owner=["A", "B"]),
    ]
    original = deepcopy(records)
    entries = {c["name"]: c for c in build_from_records(records)["clusters"]}
    assert (entries["A"]["storage_total_gb"], entries["A"]["storage_percent"]) == (1000, 11)
    assert (entries["B"]["storage_total_gb"], entries["B"]["storage_percent"]) == (500, 10)
    assert entries["A"]["vsan_enabled"] is True and entries["B"]["vsan_enabled"] is False
    assert records == original


def category(kind, keys, obj_type="VirtualMachine", *, names=None):
    return {
        "category_id": kind, "affected_object_count": len(keys),
        "affected_objects": [
            {"object_key": key, "object_type": obj_type, "object_name": name}
            for key, name in zip(keys, names or keys)
        ],
        "remediation_zh": "不要用于事实的处理建议",
    }


def finding(kind, key, detail, rule, *, owner="current", obj_type="VirtualMachine"):
    return {
        "run_id": owner, "object_key": key, "object_type": obj_type,
        "category_id": kind, "rule_id": rule, "result_status": "failed",
        "evidence": {"run_id": owner, "observed_detail": detail},
    }


def test_attention_uses_saved_evidence_once_per_object_and_only_for_selected_run():
    group = category("VM-SNAPSHOT", ["a", "b"], names=["同名", "同名"])
    a = {"snapshot_age_days_max": 12, "snapshots": [{"name": "a"}, {"name": "b"}]}
    b = {"snapshot_age_days_max": 40, "snapshots": [{"name": "c"}]}
    source = {"run_id": "current", "categories": [group], "findings": [
        finding("VM-SNAPSHOT", "a", a, "VSL-VM-001"),
        finding("VM-SNAPSHOT", "a", a, "VSL-VM-007"),
        finding("VM-SNAPSHOT", "b", b, "VSL-VM-001"),
        finding("VM-SNAPSHOT", "other", {"snapshot_age_days_max": 888}, "VSL-VM-001"),
        finding("VM-SNAPSHOT", "a", {"snapshot_age_days_max": 999}, "VSL-VM-001", owner="previous"),
    ]}
    before = deepcopy(source)
    assert attention_facts(source)["VM-SNAPSHOT"] == "最久 40 天（同名），共 3 个快照"
    assert source == before
    source["findings"][2]["evidence"]["observed_detail"] = {"snapshots": []}
    detail = attention_facts(source)["VM-SNAPSHOT"]
    assert "12 天" in detail and "已记录" in detail and "共 " not in detail


def test_attention_alarm_requires_proven_earliest_and_partial_off_days_stay_limited():
    alarm = category("VC-ALARMS", ["vc"], "vCenter")
    off = category("VM-LONG-POWERED-OFF", ["a", "b"])
    events = [{"entity_name": "later", "time": "2026-10-15Z"}, {"entity_name": "earlier", "time": "2026-09-15Z"}]
    observations = [
        finding("VC-ALARMS", "vc", {"red_alarm_count": 2, "active_red_alarms": events}, "VSL-VC-004",
                obj_type="vCenter"),
        finding("VM-LONG-POWERED-OFF", "a", {"powered_off_days": None}, "VSL-VM-018"),
        finding("VM-LONG-POWERED-OFF", "b", {"powered_off_days": 30}, "VSL-VM-018"),
    ]
    source = {"run_id": "current", "categories": [alarm, off], "findings": observations}
    result = attention_facts(source)
    assert result["VC-ALARMS"] == "2 条红色告警，最早涉及 earlier"
    assert result["VM-LONG-POWERED-OFF"] == "2 台，已记录的最长关机时间 30 天"
    del events[1]["time"]
    assert attention_facts(source)["VC-ALARMS"] == "2 条红色告警"


def test_attention_ha_iso_and_other_categories_fall_back_to_frozen_object_counts():
    groups = [
        category("CLUSTER-HA", ["c1"], "ClusterComputeResource", names=["生产集群"]),
        category("VM-CDROM", ["v3", "v1", "v2"]),
        category("OTHER", ["h1", "h2"], "HostSystem"),
    ]
    result = attention_facts({"run_id": "run", "categories": groups, "findings": []})
    assert result["CLUSTER-HA"] == "生产集群"
    assert result["VM-CDROM"] == "3 台，v1、v2"
    assert result["OTHER"] == "2 台主机"
