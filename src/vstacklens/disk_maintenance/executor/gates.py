"""Shared authorization and invariants. No SDK transport can run here."""
from __future__ import annotations

from datetime import UTC, datetime

from ..checks.rules import FAULT_STATES, cluster_checks, migration_check, new_disk_checks, precheck
from ..model import MODES, Snapshot, digest, normalize_address, supported_version
from .operations import (
    ADD, CANDIDATES, CLEAR, ENTER, EXIT, HEALTH, LED_OFF, LED_ON, REMOVE, RESOURCE_CHECK, RESCAN,
    UNDO_WHITELIST, WHITELIST, Operation, assert_plan_identity, assert_scope, dispatched_step_five, exit_context,
    in_approved_maintenance, legacy_remove_failure, new_context, new_devices, old_absent, operation,
    partition_context, removal_block_reason, same_group,
)


def require_allowed(snapshot, entries):
    allowed = {(normalize_address(address), instance.strip().casefold()) for address, instance in entries if instance.strip()}
    if not snapshot.instance_uuid or snapshot.environment[:2] not in allowed:
        raise PermissionError("vCenter 地址和 instanceUuid 未在同一条允许清单内")


def require_reserved(op, calls):
    matches = [row for row in calls if row.get("key") == op.key and row.get("status") == "reserved"]
    if len(matches) != 1 or matches[0].get("operation") != op.model_dump(mode="json"):
        raise PermissionError("缺少本次唯一的持久执行意图")
    return matches[0]


def recent_estimate(estimate, *, instant=None):
    if estimate is None or estimate.generated_at is None:
        return False
    try:
        age = ((instant or datetime.now(UTC)) - datetime.fromisoformat(estimate.generated_at)).total_seconds()
    except (ValueError, TypeError):
        return False
    return -5 <= age <= 900


CAPACITY_FIELDS = {"capacity_total": "总容量", "capacity_free": "可用容量"}
CONDITION_FIELDS = {
    "target": "目标", "migration": "迁移方式", "members": "集群成员",
    "estimate": "迁移预估", "repair_delay_minutes": "对象修复延迟",
}


def host_group_capacity(host, *, contributors_only=False):
    """Sum each capacity-tier member once, using confirmed group membership."""
    if host is None or host.groups is None or host.disks is None:
        return None
    if len({group.id for group in host.groups}) != len(host.groups):
        return None
    total = 0
    seen = set()
    for group in host.groups:
        if contributors_only:
            if group.mounted is None:
                return None
            if group.mounted is False:
                continue
        for name in group.members:
            disk = host.disk(name)
            if (name in seen or not disk or disk.role != "capacity" or disk.group_id != group.id
                    or disk.capacity is None or disk.conflicts):
                return None
            seen.add(name)
            if contributors_only:
                if disk.present is None or disk.state is None:
                    return None
                if disk.present is False or disk.state in FAULT_STATES:
                    continue
            total += disk.capacity
    return total


def migration_condition_review(run, snapshot, host):
    plan = run.plan
    current = plan.estimate_context(snapshot)
    original = run.conditions
    errors = [f"{title}与批准时不符" for key, title in CONDITION_FIELDS.items() if current[key] != original.get(key)]
    report = dict(approved=original, current=current, limits={}, shortfalls={}, errors=errors)
    entered = run.done(3) or any(row.get("status") in {"dispatching", "sent", "returned", "verified"}
                               and row.get("operation", {}).get("method") == ENTER for row in run.calls)
    report["pre_entry_estimate"] = snapshot.origin == "live" and entered
    if not entered:
        errors.extend(f"{title}与批准时不符" for key, title in CAPACITY_FIELDS.items() if current[key] != original.get(key))
        if snapshot.origin == "live" and not recent_estimate(host.estimates.get(plan.migration)):
            errors.append("进入维护前须取得有效的迁移预估")
        if migration_check(snapshot, host, plan.migration).grade == "block":
            errors.append("迁移预估未满足进入条件")
        return report

    before_total, before_free = (original.get(key) for key in CAPACITY_FIELDS)
    total, free = snapshot.capacity_total, snapshot.capacity_free
    estimate = original.get("estimate") or {}
    transfer = estimate.get("bytes_to_move")
    if (any(type(value) is not int for value in (total, free, before_total, before_free, transfer))
            or not 0 <= free <= total or not 0 <= before_free <= before_total
            or transfer < 0 or estimate.get("feasible") is not True):
        errors.append("批准预估或容量读数不完整、不可行或互相矛盾")
        return report

    baseline_host, _, group = plan.target()
    if host.maintenance is None or host.group(group.id) is None:
        errors.append("主机维护状态或原磁盘组未核实")
        return report
    excluded = host_group_capacity(baseline_host) if host.maintenance and baseline_host.maintenance is False else 0
    if excluded is None or excluded >= before_total:
        errors.append("目标主机基线容量盘清单不完整或容量与集群读数不符")
        return report

    if snapshot.origin == "live":
        for peer in plan.baseline.hosts or []:
            if peer.id == host.id:
                continue
            before = host_group_capacity(peer, contributors_only=True)
            after = host_group_capacity(snapshot.host(peer.id), contributors_only=True)
            if before is None or after is None:
                errors.append(f"{peer.id} 的容量盘贡献未核实")
            elif after < before:
                errors.append(f"{peer.id} 的容量盘贡献减少 {before - after:,} 字节")

    limits = {
        "capacity_total": max(0, before_total - excluded),
        "capacity_free": max(0, before_free - transfer - excluded),
    }
    review = run.maintenance_capacity_review
    if (host.maintenance and review and review.comparison["approved"] == original
            and review.approval.valid(digest([run.id, review.comparison]))):
        limits = {key: min(limit, review.comparison["current"][key]) for key, limit in limits.items()}
    report["limits"] = limits
    report["shortfalls"] = {key: limit - current[key] for key, limit in limits.items() if current[key] < limit}
    return report


def migration_conditions_match(run, snapshot, host):
    review = migration_condition_review(run, snapshot, host)
    return not review["errors"] and not review["shortfalls"]


def describe_condition_review(review):
    if not review:
        return ""
    before, current = review["approved"], review["current"]

    def capacity(amount):
        return f"{amount:,} 字节" if amount is not None else "未读到"

    def members(context):
        return "、".join(host_id for host_id, _ in context.get("members", [])) or "未读到"

    def estimate(context):
        result = context.get("estimate")
        if result is None:
            return "未读到"
        feasibility = {True: "可行", False: "不可行", None: "可行性未读到"}[result.get("feasible")]
        return f"{feasibility} / 迁移 {capacity(result.get('bytes_to_move'))} / 预计剩余 {capacity(result.get('free_after'))}"

    lines = []
    for key, title in CAPACITY_FIELDS.items():
        line = f"{title} · 批准 {capacity(before.get(key))} ｜ 当前 {capacity(current[key])}"
        if key in review["limits"]:
            line += f" ｜ 下限 {capacity(review['limits'][key])}"
        if key in review["shortfalls"]:
            line += f" ｜ 低于下限 {capacity(review['shortfalls'][key])}"
        lines.append(line)
    estimate_note = "（维护前归档）" if review["pre_entry_estimate"] else ""
    lines.extend((f"集群成员 · 批准 {members(before)} ｜ 当前 {members(current)}",
                  f"预估 · 批准 {estimate(before)} ｜ 当前{estimate_note} {estimate(current)}", *review["errors"]))
    return "\n".join(lines)


def resource_operation(plan, mode):
    host, disk, group = plan.target()
    address, instance, cluster = plan.baseline.environment
    return Operation(step=2, method=RESOURCE_CHECK, phase="preflight",
        target=dict(address=address, instance_uuid=instance, cluster_id=cluster,
                    host_id=host.id, host_uuid=host.uuid, group_id=group.id,
                    disk_uuid=disk.vsan_uuid, vsan_node_uuid=host.vsan_node_uuid),
        parameters=dict(mode=mode, operation="EnterMaintenanceMode"))


def resource_scope(plan):
    op = resource_operation(plan, next(iter(MODES)))
    return digest(op.target)


def live_cluster_lock(plan):
    return digest(["disk-maintenance", plan.baseline.environment])[:32]


def resource_host(plan, snapshot):
    if issue := plan.baseline.vsan_node_issue or snapshot.vsan_node_issue:
        raise PermissionError(issue)
    return assert_scope(plan, snapshot)


def check_resource_operation(op, round_, registry, fresh):
    plan = round_.plan
    host = resource_host(plan, fresh)
    require_allowed(fresh, registry)
    mode = op.parameters.get("mode")
    _, old, group = plan.target()
    disk = host.disk(old.name)
    current_group = host.group(group.id)
    if (op.method != RESOURCE_CHECK or op.step != 2 or op.side is not None or mode not in MODES
            or op != resource_operation(plan, mode) or round_.scope != resource_scope(plan)
            or host.maintenance is not False):
        raise PermissionError("主动预检未绑定指定普通 OSA 主机、集群和合法迁移方式")
    if (not disk or not disk.same_device(old) or disk.vsan_uuid != old.vsan_uuid or disk.conflicts
            or not current_group or current_group != group):
        raise PermissionError("主动预检的旧盘或原组身份变化")
    if any(row.grade == "block" for row in precheck(fresh, host.id, old.name)
           if row.code in {"DC-01", "DC-02", "DC-03", "DC-04", "DH-01", "DD-01", "DD-02", "DD-03", "DD-04"}):
        raise PermissionError("当前架构、拓扑或容量盘范围不支持主动预检")
    if not round_.approval.valid(round_.scope) or (
            mode != next((candidate for candidate in MODES if candidate not in round_.estimates), None)):
        raise PermissionError("主动预检只接受具名的一轮串行两种方式")
    require_reserved(op, round_.calls)


def check_operation(op: Operation, run, allowed_vcenters, fresh: Snapshot, *, lit=(), swapped=False, health_retests=0):
    if op.phase == "preflight":
        check_resource_operation(op, run, allowed_vcenters, fresh)
        return
    host = assert_plan_identity(run, fresh)
    require_allowed(fresh, allowed_vcenters)
    if op.method in CANDIDATES:
        raise PermissionError("候选方法默认关闭，需要先由 Claude 在嵌套环境核实")
    methods = UNDO_WHITELIST if run.phase == "undo" else WHITELIST
    if (op.phase != run.phase or op.step != run.step
            or op.step not in methods.get(op.method, ()) or run.status != "running"):
        raise PermissionError("vCenter、步骤、方向或方法超出允许范围")
    if run.done(op.step, phase=run.phase):
        raise PermissionError("此步骤已经读回完成")
    expected = operation(run, op.method, side=op.side)
    if digest(expected) != digest(op):
        raise PermissionError("对象或参数与已确认方案不一致")
    if (op.method == ENTER and host.maintenance is not False or
            op.method != ENTER and not in_approved_maintenance(run, host)):
        raise PermissionError("主机维护状态或实际数据迁移方式与方案不一致")
    reserved = require_reserved(op, run.calls)
    _, old, group = run.plan.target()
    original = set(group.members)
    removed = original - {old.name}
    disk = host.disk(old.name if op.side == "old" else run.new_disk.name if op.side == "new" and run.new_disk else None)
    plan_disk = old if op.side == "old" else run.new_disk
    if op.side is not None:
        if (not disk or not plan_disk or not disk.same_device(plan_disk) or disk.conflicts
                or disk.capacity != plan_disk.capacity or disk.media != plan_disk.media):
            raise PermissionError("指定盘的身份、容量或介质已变化")
    if host.auto_claim is not False:
        raise PermissionError("自动认领未确认关闭")
    if run.phase == "execute":
        expected_members = original if op.step <= 5 else removed
        if op.step >= 10:
            if not run.new_disk:
                raise PermissionError("原组应包含的已确认新盘不存在")
            expected_members = removed | {run.new_disk.name}
    else:
        expected_members = removed if op.method == ADD else original
    if not same_group(run, fresh, expected_members):
        raise PermissionError("新读原组、缓存盘或容量成员与本步范围不一致")
    if run.phase == "execute":
        if not all(run.done(step) for step in range(1, op.step)):
            raise PermissionError("尚未完成此调用前的所有步骤")
        if not migration_conditions_match(run, fresh, host):
            raise PermissionError("最新迁移预估或容量与批准条件不一致")
        for row in cluster_checks(fresh, host, old):
            approval = run.updated_risks.get(row.code) or run.plan.risks.get(row.code)
            if row.grade == "block" or (row.grade == "confirm" and
                    (not approval or not approval.valid(run.plan.risk_context(row)))):
                raise PermissionError(f"{row.code} 本次集群重新核查存在阻断或未确认风险")
    elif (not run.undo_approval.valid(digest([run.id, "undo", run.plan.binding()]))
            or swapped or run.swap.confirmed):
        raise PermissionError("撤销未获确认或旧盘已进入物理更换阶段")
    if op.method == ENTER:
        if op.side is not None or run.plan.approval_errors() or not same_group(run, fresh, original):
            raise PermissionError("进入维护前的确认或原组证据不完整")
    elif op.method == REMOVE:
        if issue := removal_block_reason(run, host):
            raise PermissionError(issue)
        previous = dispatched_step_five(run)
        if previous or reserved.get("retry_of"):
            failed = legacy_remove_failure(run, op)
            if (failed is None or previous != [failed] or reserved.get("retry_of") != failed["task_id"]
                    or any(row.get("dispatch_at") and row.get("status") not in {"verified", "task_failed", "rejected"}
                           for row in run.calls)):
                raise PermissionError("第 5 步已有调用或未结束 Task，当前记录不符合单次旧参数重试条件")
        if not same_group(run, fresh, original) or host.auto_claim is not False:
            raise PermissionError("原组已变化或自动认领未确认关闭")
        if disk.state in FAULT_STATES:
            dep = fresh.dependency(disk)
            if not dep or dep.without_healthy_copy != []:
                raise PermissionError("未证明无对象只依赖目标坏盘")
        if (disk.state != old.state or disk.present != old.present
                or disk.vsan_uuid != old.vsan_uuid or disk.location != old.location):
            raise PermissionError("旧盘状态、vSAN UUID 或位置与确认范围不一致")
    elif op.method == LED_ON:
        correct_side = (op.step == 4 and op.side == "old") or (op.step == 8 and op.side == "new" and run.locate_new)
        if (not correct_side or disk.present is not True or disk.locator_supported is not True
                or disk.locator_on is not False or disk.location != plan_disk.location):
            raise PermissionError("定位灯只能点亮当前已核对且可控的指定设备")
        if op.side == "new" and (new_context(disk) != new_context(plan_disk)
                                 or not run.new_approval.valid(new_context(disk))):
            raise PermissionError("新盘定位未绑定当前身份核验")
    elif op.method == LED_OFF:
        if not disk or disk.name not in lit or disk.present is not True:
            raise PermissionError("只能关闭本次点亮且仍可见的磁盘")
    elif op.method == RESCAN:
        if op.side is not None or not swapped or not old_absent(host, old, fresh) or not same_group(run, fresh, removed):
            raise PermissionError("未核对旧盘移出与物理换盘，拒绝重扫")
    elif op.method in {ADD, CLEAR}:
        if not same_group(run, fresh, removed) or host.auto_claim is not False or disk.present is not True or disk.occupied is not False:
            raise PermissionError("目标盘仍占用，或原缓存盘和容量成员已变化")
        if run.phase == "execute":
            if (op.side != "new" or new_context(disk) != new_context(plan_disk)
                    or not run.new_approval.valid(new_context(disk))):
                raise PermissionError("新盘不是经工程师确认的同一物理设备")
            candidates = [d for hid, d in new_devices(fresh, run.plan.baseline) if hid == host.id]
            checks = new_disk_checks(fresh, host, old, group, candidates, disk, selected=True)
            for row in checks:
                if row.grade == "block":
                    raise PermissionError(row.title + "未满足")
                if row.code == "DN-06" and row.grade == "confirm":
                    if not run.new_risks.get(row.code) or not run.new_risks[row.code].valid(new_context(disk)):
                        raise PermissionError("嵌套盘兼容性与位置缺项未确认")
        elif op.side != "old" or old.state != "healthy" or not run.done(5) or disk.vsan_uuid:
            raise PermissionError("仅可在拔盘前撤销计划内旧盘的移出")
        if op.method == CLEAR:
            if fresh.origin == "live" and (disk.partition_format not in {"gpt", "mbr"} or disk.partition_format != plan_disk.partition_format):
                raise PermissionError("新盘分区格式未读到或发生变化")
            approval = run.new_risks.get("DN-05")
            if (not disk.path or disk.path != plan_disk.path or not disk.partitions
                    or not approval or not approval.valid(partition_context(disk))):
                raise PermissionError("分区内容或对应确认已改变")
        elif disk.partitions != [] or disk.eligible is not True:
            raise PermissionError("加入要求当前无分区且 SDK 资格明确可用")
    elif op.method == HEALTH:
        if op.side is not None or health_retests or not fresh.sync or not fresh.sync.idle:
            raise PermissionError("健康重测仅可在同步结束后针对本集群发一次")
    elif op.method == EXIT:
        if (op.side is not None or not run.exit_approval.valid(exit_context(run))
                or not run.done(11, phase=run.phase) or lit
                or (run.phase == "undo" and not run.maintenance_owned)):
            raise PermissionError("退出维护需要单独确认并完成对应读回")
