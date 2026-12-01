"""Capacity readbacks, reviewed drift and maintenance provenance with fake SDK tasks."""
from copy import deepcopy

import pytest

from vstacklens.disk_maintenance.executor import cli
from vstacklens.disk_maintenance.executor.engine import Engine
from vstacklens.disk_maintenance.executor.gates import host_group_capacity, migration_condition_review
from vstacklens.disk_maintenance.executor.live_backend import LiveWriteBackend
from vstacklens.disk_maintenance.executor.operations import (
    ENTER, ENTER_MODE_SOURCE, EXIT, LED_ON, REMOVE, RESOURCE_CHECK, maintenance_mode_for,
)
from vstacklens.disk_maintenance.executor.scenarios import GIB, HOST, NEW, OLD, disk_for
from vstacklens.disk_maintenance.model import ACCESS, FULL, Approval, DiskGroup
from vstacklens.vsan_expansion.store.repository import read_json, write_json

from test_dm_live_backend import configured, method_calls, start
from test_scenarios import approval, approved_plan


def reopen(repo, fake, record_id):
    run = repo.load_run(record_id)
    return Engine.load(repo, record_id, live_backend=LiveWriteBackend(repo, fake, run.plan))


def test_actual_capacity_numbers_continue_an_old_record_through_step_five(tmp_path):
    fake, repo, _ = configured(tmp_path)
    target = fake.snapshot.host(HOST)
    for disk in target.disks:
        if disk.role == "capacity":
            disk.capacity = 107374182400
    fake.snapshot.capacity_total = 858926350336
    fake.snapshot.capacity_free = 831663816056
    target.estimates[FULL].bytes_to_move = 5058330624
    target.estimates[FULL].free_after = 620874935834
    fake._refresh_estimate(FULL)
    plan = approved_plan("S-01", current=fake.plan_snapshot())
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    assert engine.execute(stop_after=3).status == "requested_stop"
    fake.snapshot.capacity_total = 644194762752
    fake.snapshot.capacity_free = 620306435610
    original = read_json(engine.path)
    original.pop("condition_review")
    original.pop("maintenance_capacity_review")
    original["status"], original["step"] = "reconfirm", 4
    write_json(engine.path, original)
    engine = reopen(repo, fake, engine.record.id)
    latest = engine.backend.read(engine.record)
    review = migration_condition_review(engine.record, latest, latest.host(HOST))
    assert review["limits"] == {"capacity_total": 644177985536, "capacity_free": 611857120632}
    assert not review["errors"] and not review["shortfalls"]
    result = engine.execute(stop_after=5)
    assert result.status == "requested_stop" and result.done(4) and result.done(5), result.message
    assert len(method_calls(fake, ENTER)) == len(method_calls(fake, REMOVE)) == 1
    assert not method_calls(fake, RESOURCE_CHECK)
    assert result.last_read.host(HOST).disk(OLD).group_id is None
    assert result.last_read.host(HOST).maintenance_mode is None
    assert result.last_read.evidence[f"host.{HOST}.maintenance_mode"].source == ENTER_MODE_SOURCE


def put_second_group(host, *, bytes_per_disk=50 * GIB):
    cache = disk_for("naa.second-cache", role="cache")
    capacity = disk_for("naa.second-capacity", role="capacity", capacity=bytes_per_disk)
    cache.group_id = capacity.group_id = "second-group"
    host.disks.extend([cache, capacity])
    host.groups.append(DiskGroup(id=cache.group_id, cache=cache.name, members=[capacity.name],
                                 all_flash=True, mounted=True, efficiency="none"))
    return capacity


def test_capacity_bound_uses_other_groups_but_counts_no_extra_capacity_after_remove(tmp_path):
    fake, repo, _ = configured(tmp_path)
    target = fake.snapshot.host(HOST)
    put_second_group(target)
    plan = approved_plan("S-01", current=fake.plan_snapshot())
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    assert engine.execute(stop_after=3).status == "requested_stop"
    assert host_group_capacity(target) == 1650 * GIB
    fake.snapshot.capacity_total -= 1650 * GIB
    fake.snapshot.capacity_free -= 1650 * GIB
    assert engine.execute(stop_after=5).status == "requested_stop", engine.record.message
    fake.snapshot.capacity_total -= 1
    result = engine.execute()
    assert result.status == "reconfirm" and not result.done(6)
    assert result.condition_review["shortfalls"] == {"capacity_total": 1}
    assert len(method_calls(fake, REMOVE)) == 1


def stop_for_capacity(fake, engine):
    assert engine.execute(stop_after=3).status == "requested_stop"
    # Both peers and the target inventory stay put. The current free reading
    # is ten bytes below the automatically approved floor.
    fake.snapshot.capacity_total -= 1600 * GIB
    fake.snapshot.capacity_free = 100 * GIB - 10
    result = engine.execute(stop_after=4)
    assert result.status == "reconfirm" and not result.done(4)
    assert result.condition_review["shortfalls"] == {"capacity_free": 10}
    return result


def test_cli_reconfirmation_is_bound_to_reviewed_values_and_has_a_floor(tmp_path, monkeypatch, capsys):
    fake, repo, engine = start(tmp_path)
    r = stop_for_capacity(fake, engine)
    monkeypatch.setattr(cli, "_reader", lambda _: fake)
    args = ["--data-dir", str(repo.root), "execute", "--record", r.id, "--continue", "--live",
            "--stop-after", "4", "--poll-seconds", "0"]
    assert cli.main(args) == 1
    report = capsys.readouterr().out
    assert all(token in report for token in ("总容量", "可用容量", "集群成员", "预估", "批准", "当前", "低于下限 10 字节",
                                              ENTER_MODE_SOURCE))
    assert cli.main(args + ["--reconfirm"]) == 1
    assert repo.load_run(r.id).maintenance_capacity_review is None

    confirm = ["--reconfirm", "--by", "测试复核工程师", "--note", "核实容量差异并接受此次读数"]
    fake.snapshot.capacity_free -= 1
    assert cli.main(args + confirm) == 1
    newer = repo.load_run(r.id)
    assert newer.condition_review["shortfalls"] == {"capacity_free": 11}
    assert newer.maintenance_capacity_review is None and not method_calls(fake, LED_ON)
    assert cli.main(args + confirm) == 0
    engine = reopen(repo, fake, r.id)
    persisted = engine.record.maintenance_capacity_review
    assert persisted.approval.by == "测试复核工程师" and persisted.approval.at and persisted.approval.note
    assert persisted.comparison["current"]["capacity_free"] == fake.snapshot.capacity_free
    assert persisted.comparison["approved"] == engine.record.conditions
    assert engine.record.done(4) and not engine.record.done(5)
    assert not method_calls(fake, RESOURCE_CHECK) and len(method_calls(fake, ENTER)) == 1

    fake.snapshot.capacity_free -= 1
    assert engine.execute(stop_after=5).status == "reconfirm"
    assert engine.record.condition_review["shortfalls"] == {"capacity_free": 1}
    assert not method_calls(fake, REMOVE)


@pytest.mark.parametrize("problem", ["peer_down", "object_health", "members", "original_group", "peer_capacity"])
def test_capacity_review_cannot_authorize_other_blocks(tmp_path, problem):
    fake, repo, _ = configured(tmp_path)
    peer = fake.snapshot.hosts[1]
    peer_disk = put_second_group(peer)
    plan = approved_plan("S-01", current=fake.plan_snapshot())
    engine = Engine.start(repo, plan, live_backend=LiveWriteBackend(repo, fake, plan))
    stop_for_capacity(fake, engine)
    if problem == "peer_down":
        peer.connected = False
    elif problem == "object_health":
        fake.snapshot.inaccessible = 1
    elif problem == "members":
        fake.snapshot.hosts[-1].uuid = "another-enrolled-host"
    elif problem == "original_group":
        fake.snapshot.host(HOST).groups[0].members.remove(OLD)
    else:
        peer_disk.capacity -= 1
    first = engine.reconfirm(approval())
    assert first.status in {"reconfirm", "blocked"}
    # If the workflow updated its report, confirming that exact report
    # must still be unable to approve the independent block.
    if first.status == "reconfirm":
        assert engine.reconfirm(approval()).status == "reconfirm"
    assert engine.record.maintenance_capacity_review is None
    assert engine.execute(stop_after=4).status in {"reconfirm", "blocked"}
    assert len(fake.calls) == 1


def test_missing_maintenance_mode_requires_verified_enter_and_exit_latches(tmp_path):
    fake, repo, engine = start(tmp_path)
    assert engine.execute(stop_after=3).status == "requested_stop"
    host = fake.snapshot.host(HOST)
    finished = engine.record
    assert maintenance_mode_for(finished, host) == (FULL, ENTER_MODE_SOURCE)
    for change in ("unowned", "missing_task", "unverified", "wrong_action", "missing_readback"):
        unproved = deepcopy(finished)
        receipt = unproved.calls[0]
        if change == "unowned":
            unproved.maintenance_owned = False
        elif change == "missing_task":
            receipt.pop("task_id")
        elif change == "unverified":
            receipt["status"] = "returned"
        elif change == "wrong_action":
            receipt["operation"]["parameters"]["maintenanceSpec"]["vsanMode"]["objectAction"] = ACCESS
        else:
            unproved.steps["execute:3"].after = None
        assert maintenance_mode_for(unproved, host) == (None, None)
    host.maintenance_mode = ACCESS
    assert maintenance_mode_for(finished, host) == (ACCESS, "SDK 读回")

    host.maintenance, host.maintenance_mode = False, None
    stopped = engine.execute()
    assert stopped.status == "blocked" and stopped.maintenance_lost and "已退出" in stopped.message
    host.maintenance = True
    assert reopen(repo, fake, stopped.id).execute().status == "blocked"
    assert len(fake.calls) == 1


def test_exit_readback_rechecks_returned_capacity_without_repeating_exit(tmp_path):
    fake, _, engine = start(tmp_path)
    assert engine.execute(stop_after=3).status == "requested_stop"
    before_total, before_free = fake.snapshot.capacity_total, fake.snapshot.capacity_free
    fake.snapshot.capacity_total -= 1600 * GIB
    fake.snapshot.capacity_free -= 1600 * GIB
    assert engine.execute().status == "awaiting_swap"
    fake.swap()
    assert engine.confirm_swap(approval()).status == "ready"
    assert engine.execute().status == "awaiting_new_disk"
    assert engine.confirm_new(NEW, approval()).status == "ready"
    assert engine.execute().status == "awaiting_exit", engine.record.message
    out = engine.exit_maintenance(approval())
    assert out.status == "blocked" and out.done(12) and not out.done(13)
    assert out.step == 13 and "退出维护后的容量" in out.message
    fake.snapshot.capacity_total, fake.snapshot.capacity_free = before_total, before_free
    assert engine.execute().status == "completed" and len(method_calls(fake, EXIT)) == 1
