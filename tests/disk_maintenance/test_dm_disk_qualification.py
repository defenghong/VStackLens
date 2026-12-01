"""Replay SDK model names and the existing DN-06 approval flow."""
import pytest

from vstacklens.disk_maintenance.checks.rules import new_disk_checks
from vstacklens.disk_maintenance.executor.operations import ADD, new_context
from vstacklens.disk_maintenance.executor.scenarios import HOST, NEW, OLD, disk_for, fixture

from test_dm_live_backend import method_calls, start
from test_dm_readers import fake_reader
from test_remove_maintenance import load_live
from test_scenarios import approval


@pytest.mark.parametrize("model,expected", [
    ("VMware Virtual Platform", True), ("VMware7,1", True), ("VMware8,1", True),
    ("ProLiant DL380 Gen10", False), ("PowerEdge R750", False), ("", None), (None, None),
])
def test_nested_model_is_read_from_sdk_inventory(model, expected):
    reader, _, cluster, _ = fake_reader()
    cluster.host[0].hardware.systemInfo.model = model
    assert reader.read(cluster._moId).hosts[0].nested is expected


@pytest.mark.parametrize("qualification,eligible,partitions,hcl,location,grade", [
    ("eligible", True, [], True, ["Slot 8"], "pass"),
    ("eligible", True, [], None, ["Slot 8"], "confirm"),
    ("eligible", True, [], True, [], "confirm"),
    ("eligible", True, [], False, [], "block"),
    ("ineligible", False, [], True, ["Slot 8"], "block"),
    ("inUse", False, [], True, ["Slot 8"], "block"),
    (None, None, [], None, [], "block"),
    ("ineligible_partitions", False, [{"number": 1, "kind": "vmfs"}], True, ["Slot 8"], "pass"),
    ("ineligible_partitions", False, [{"number": 1, "kind": "vmfs"}], None, [], "block"),
])
def test_dn06_classification(qualification, eligible, partitions, hcl, location, grade):
    from vstacklens.disk_maintenance.model import Partition

    snapshot = fixture("S-01")
    host = snapshot.host(HOST)
    disk = disk_for(NEW)
    disk.qualification, disk.eligible, disk.hcl_supported, disk.location = qualification, eligible, hcl, location
    disk.partitions = [Partition(**part) for part in partitions]
    old = host.disk(OLD)
    host.disks.append(disk)
    checks = new_disk_checks(snapshot, host, old, host.group(old.group_id), [disk], disk, selected=True)
    assert next(row for row in checks if row.code == "DN-06").grade == grade


def prepare_new_disk(tmp_path, *, nested=True, location=None, **overrides):
    fake, repo, engine = start(tmp_path)
    assert engine.execute().status == "awaiting_swap"
    fake.swap()
    host = fake.snapshot.host(HOST)
    host.nested = nested
    disk = host.disk(NEW)
    disk.hcl_supported, disk.location = None, location
    for name, value in overrides.items():
        setattr(disk, name, value)
    assert engine.confirm_swap(approval()).status == "ready"
    assert engine.execute().status == "awaiting_new_disk"
    return fake, repo, engine, disk


@pytest.mark.parametrize("nested,location", [(True, None), (False, ["Slot 8"])])
def test_dn06_requires_named_confirmation_and_reuses_it_on_resume(tmp_path, nested, location):
    fake, repo, engine, disk = prepare_new_disk(tmp_path, nested=nested, location=location)
    assert engine.confirm_new(NEW, approval()).status == "ready"
    before = len(fake.calls)
    pending = engine.execute()
    assert pending.status == "awaiting_new_disk" and "DN-06" in pending.message
    assert len(fake.calls) == before
    confirmed = engine.confirm_new(NEW, approval(), nested=True)
    assert confirmed.new_risks["DN-06"].valid(new_context(disk))

    resumed = load_live(fake, repo, confirmed.id)
    assert resumed.execute(stop_after=9).status == "requested_stop"
    assert len(method_calls(fake, ADD)) == 1


@pytest.mark.parametrize("overrides,code", [
    ({"hcl_supported": False}, "DN-06"),
    ({"qualification": "ineligible", "eligible": False}, "DN-06"),
    ({"qualification": "inUse", "eligible": False}, "DN-06"),
    ({"media": "hdd"}, "DN-03"),
])
def test_named_confirmation_does_not_bypass_blocker(tmp_path, overrides, code):
    fake, _, engine, _ = prepare_new_disk(tmp_path, **overrides)
    assert engine.confirm_new(NEW, approval(), nested=True).status == "ready"
    before = len(fake.calls)
    stopped = engine.execute()
    assert stopped.status == "blocked" and code in stopped.message
    assert len(fake.calls) == before


def test_changed_location_on_same_disk_requires_new_confirmation(tmp_path):
    fake, repo, engine, disk = prepare_new_disk(tmp_path)
    confirmed = engine.confirm_new(NEW, approval(), nested=True)
    disk.location = ["Slot changed"]
    before = len(fake.calls)
    resumed = load_live(fake, repo, confirmed.id)
    pending = resumed.execute()
    assert pending.status == "awaiting_new_disk" and "重新具名核验" in pending.message
    assert not pending.new_risks["DN-06"].valid(new_context(disk))
    assert len(fake.calls) == before
    assert resumed.confirm_new(NEW, approval(), nested=True).status == "ready"
    assert resumed.execute(stop_after=8).status == "requested_stop"
