import json
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim

from vstacklens.disk_maintenance.checks.rules import precheck
from vstacklens.disk_maintenance.executor import cli
from vstacklens.disk_maintenance.executor.scenarios import HOST, OLD, disk_for, fixture
from vstacklens.disk_maintenance.readers.guard import query
from vstacklens.disk_maintenance.readers.live import LiveReader, ReadScope

from test_dm_readers import fake_reader


def component_sample(snapshot, replica_state=5):
    target = snapshot.host(HOST).disk(OLD)
    alternate, witness = disk_for("naa.copy", role="capacity"), disk_for("naa.vote", role="capacity")
    peer, third = snapshot.hosts[1:3]
    peer.disks, third.disks = [alternate], [witness]
    object_id = "演练对象 D"
    layout, lsom, disks = {"type": "RAID_1"}, {}, {}
    for index, (item, host, state) in enumerate(((target, snapshot.host(HOST), 6),
             (alternate, peer, replica_state), (witness, third, 5)), start=1):
        key = f"component-{index}"
        owner = host.vsan_node_uuid
        layout[f"child-{index}"] = {
            "type": "Witness" if index == 3 else "Component", "componentUuid": key,
            "diskUuid": item.vsan_uuid, "attributes": {"componentState": state, "nVotes": 1, "faultDomainId": owner}}
        lsom[key] = {"uuid": key, "type": "LSOM_OBJECT", "owner": owner,
                     "content": {"diskUuid": item.vsan_uuid, "compositeUuid": object_id}}
        disks[item.vsan_uuid] = {"uuid": item.vsan_uuid, "type": "DISK", "owner": owner}
    config = {"uuid": object_id, "type": "DOM_OBJECT", "content": {"type": "Configuration", "child-1": layout}}
    return dict(objects_on_disks={target.vsan_uuid: [object_id]}, dom_objects={object_id: {"config": config}},
                lsom_objects=lsom, disk_objects=disks)


@pytest.mark.parametrize("variant,expected", [
    ("healthy_copy", "pass"), ("sole_data", "block"), ("read_failure", "block"),
    ("unknown_numeric_state", "block"), ("orphan_coverage", "block"),
])
def test_dd07_scoped_component_results_do_not_guess_layout(variant, expected):
    s = fixture("S-04")
    s.origin = "live"
    s.dependencies = []
    host = s.host(HOST)
    old = host.disk(OLD)
    payload = component_sample(s, 6 if variant == "sole_data" else 999 if variant == "unknown_numeric_state" else 5)
    if variant == "orphan_coverage":
        payload["lsom_objects"]["orphan"] = {**payload["lsom_objects"]["component-1"], "uuid": "orphan"}
    seen = []
    def invoke(*, disks):
        seen.append(disks)
        if variant == "read_failure":
            raise RuntimeError("构造查询失败")
        return json.dumps(payload)
    native = NS(_moId=HOST, hardware=NS(systemInfo=NS(uuid=host.uuid)),
                configManager=NS(vsanInternalSystem=NS(QueryObjectsOnPhysicalVsanDisk=invoke)))
    scope = ReadScope(None, None, [native], {}, s, ())
    LiveReader._disk_dependency(None, scope, host, old, probe=True)
    assert seen == [[old.vsan_uuid]]
    rows = {row.code: row for row in precheck(s, HOST, OLD)}
    assert rows["DD-07"].grade == expected
    if variant in {"healthy_copy", "sole_data"}:
        proof = s.dependency(old)
        item = proof.objects["演练对象 D"]
        assert item["healthy_data_elsewhere"] == (variant == "healthy_copy")
        assert len(item["components"]) == 3
        assert proof.without_healthy_copy == ([] if variant == "healthy_copy" else ["演练对象 D"])
    else:
        assert s.dependency(old) is None


def test_probe_cli_is_read_only_and_emits_json_and_summary(tmp_path, monkeypatch):
    reader, calls, _, _ = fake_reader()
    monkeypatch.setattr(cli, "LiveReader", lambda *_args, **_kw: reader)
    monkeypatch.setattr(cli, "password", lambda *_: "构造凭据")
    path = tmp_path / "probe.json"
    args = ["probe", "--vcenter", "test-vcenter.invalid", "--user", "构造管理员", "--cluster", "domain-c1",
            "--host", "host-01", "--disk", "naa.old", "--output", str(path)]
    assert cli.main(args) == 0
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["selected_disk"] == "naa.old"
    assert evidence["snapshot"]["observations"]["topology"]["vsanEsaEnabled"] is False
    assert "只读探针" in path.with_suffix(".md").read_text(encoding="utf-8")
    assert "disk_dependencies" in evidence["snapshot"]["evidence"]
    names = {name for name, _ in calls}
    assert "GetResourceCheckStatus" in names
    assert "VsanPerformResourceCheck" not in names and not any("_Task" in n for n in names)
    assert vim.host.VsanInternalSystem._GetMethodInfo("QueryObjectsOnPhysicalVsanDisk").result is str
    with pytest.raises(PermissionError):
        query(NS(), "QueryObjectsOnPhysicalVsanDisk", disks=["one", "two"])
