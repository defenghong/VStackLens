"""Classify failed tasks by observed operation, initiator and time window."""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from vstacklens.deep.collection_window import grading_exclusion, grading_window, instant
from vstacklens.deep.contracts import DatasetRecord, DeepEntity, DeepOccurrence, DeepWindow
from vstacklens.deep.customer_text import INTERNAL_SERVICE_ACCOUNT
from vstacklens.deep.event_collection import event_time
from vstacklens.deep.event_rules import matches_event, vm_power_operation
from vstacklens.deep.migration_presence import failure_reason, migration_task


LABELS = {
    "createsnapshot": "创建虚拟机快照", "createsnapshotex": "创建虚拟机快照",
    "removesnapshot": "删除虚拟机快照", "removeallsnapshots": "删除虚拟机快照",
    "reverttosnapshot": "恢复虚拟机快照", "consolidatevmdisks": "合并虚拟机磁盘",
    "relocate": "迁移虚拟机", "relocatevm": "迁移虚拟机",
    "migrate": "迁移虚拟机", "migratevm": "迁移虚拟机",
    "drm.executevmotionlro": "DRS 自动迁移虚拟机",
    "clone": "克隆虚拟机", "clonevm": "克隆虚拟机",
    "poweron": "启动虚拟机", "poweronvm": "启动虚拟机",
    "poweroff": "关闭虚拟机", "poweroffvm": "关闭虚拟机",
    "reconfig": "修改虚拟机配置", "reconfigvm": "修改虚拟机配置", "reconfigure": "修改虚拟机配置",
    "entermaintenancemode": "主机进入维护模式", "exitmaintenancemode": "主机退出维护模式",
    "downloadpatchdefinitions": "下载补丁定义",
    "com.vmware.vcintegrity.sigupdatetask": "补丁库签名更新",
    "com.vmware.vcintegrity.lifecycle.syncdepotstask": "同步补丁库",
    "com.vmware.vsphere.client.plugindownloadtask": "下载 vSphere Client 插件",
    "com.vmware.content.library.create": "新建内容库",
    "com.vmware.content.library.sync": "同步内容库",
    "resourcepool.importvapplro": "导入虚拟机模板",
    "httpnfclease.pullfromurls": "下载虚拟机模板文件",
    "com.vmware.ovfs.importsession.create": "部署 OVF 模板",
    "virtualmachine.exportvmlro": "导出 OVF 模板",
    "mounttoolsinstaller": "挂载 VMware Tools 安装盘",
    "filemanager.deletefile": "删除数据存储文件",
    "filemanager.delete": "删除数据存储文件",
    "filemanager.copyfile": "复制数据存储文件",
    "dvs.distributedvirtualportgroup.reconfigure": "修改分布式端口组",
    "eam.agent.install": "安装集群组件",
    "com.vmware.wcp.appplatform.clusterservice.create": "创建 Kubernetes 集群服务",
    "createresourcepool": "新建资源池",
}
AUTO_TASKS = {"com.vmware.vcintegrity.sigupdatetask", "com.vmware.vcintegrity.lifecycle.syncdepotstask"}
_UNKNOWN = {"", "task", "unknown", "none", "null"}
_ACTOR_LABELS = {
    "vmware vsphere lifecycle manager update download": "生命周期管理器自动下载任务",
    "com.vmware.vim.eam": "vCenter 内部服务（虚拟机代理管理服务）",
    "com.vmware.vcintegrity": "vCenter 内部服务（生命周期管理服务）",
}
BEIJING = ZoneInfo("Asia/Shanghai")
PATCH_MEANING = "生命周期管理器每天自动从 VMware 官网下载补丁清单，下载失败后，它判断主机缺哪些补丁的依据就不再更新。不影响业务运行。"
PATCH_ADVICE = "确认 vCenter 能否访问外网或代理；内网环境改用离线补丁库（UMDS 或手动导入离线包），不需要时在生命周期管理器里关闭自动下载。"
WINDOW_MEANING = "同一时段内多种操作接连失败，通常是一次部署、导入或测试没有完成，不代表系统持续故障。"
WINDOW_ADVICE = "确认这次操作最终是否已完成；仍需要的话，按明细里最先失败的那一项排查。"
AUTO_MEANING = "计划任务或系统任务反复失败，依赖它的定期工作可能积压。"
MANUAL_MEANING = "同一任务在同一对象上反复失败，对应的操作可能尚未完成。"
TASK_ADVICE = "在 vCenter 任务与事件中按明细核对任务、对象和错误，再确认对应操作是否已完成。"


def _operation(row):
    for field in ("description_id", "descriptionId", "name"):
        name = str(row.get(field) or "").strip()
        if name.casefold() in _UNKNOWN or name.startswith("<"):
            continue
        key = name.casefold()
        method = key.rsplit(".", 1)[-1].removesuffix("_task").replace(" ", "")
        label = LABELS.get(key) or LABELS.get(method)
        return (label or key), (label or name), name
    return None


def failure_groups(rows, *, window=None):
    """Provide the operation and object counts in the read-only task snapshot."""
    grouped = defaultdict(list)
    missing = Counter()
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            missing["type_or_object_or_time"] += 1
            continue
        key = row.get("task_key")
        if key:
            if key in seen:
                continue
            seen.add(key)
        stamp = instant(row.get("timestamp"))
        if window and stamp and grading_exclusion(stamp, window):
            missing["outside_window"] += 1
            continue
        operation = _operation(row)
        name = str(row.get("entity") or "").strip()
        if not operation or not name or stamp is None:
            missing["type_or_object_or_time"] += 1
            continue
        scope = str(row.get("entity_id") or "") or name
        grouped[operation[0], scope].append((row, stamp, operation[1], operation[2]))
    return grouped, missing


@dataclass(frozen=True, slots=True)
class Failure:
    record: DatasetRecord
    index: int
    row: dict
    stamp: datetime
    operation: str
    label: str
    method: str
    name: str
    object_id: str

    @property
    def target(self):
        return DeepEntity(
            type=self.row.get("entity_type") or "TaskTarget",
            stable_id=self.object_id or f"task-target:unknown:{self.operation}",
            display_ref=self.name or "未记录对象",
        )


def _actor_label(value):
    original = str(value).strip()
    name = original.casefold().rsplit("\\", 1)[-1]
    return _ACTOR_LABELS.get(name) or ("vCenter 内部服务" if INTERNAL_SERVICE_ACCOUNT.search(original) else original)


def _case_rows(items, kind):
    grouped = defaultdict(list)
    for item in items:
        if kind == "task_window" and item.name:
            key = item.operation, item.name, str(item.row.get("entity_type") or "TaskTarget").removeprefix("vim.")
        else:
            key = item.operation, item.object_id
        grouped[key].append(item)
    rows = []
    for group in grouped.values():
        first, last = group[0], group[-1]
        identifiers = {item.row.get("entity_id") for item in group}
        same_name = len(identifiers) if kind == "task_window" and all(identifiers) and len(identifiers) > 1 else None
        actors = list(dict.fromkeys(_actor_label(item.row["initiator_name"]) for item in group if item.row.get("initiator_name")))
        errors = list(dict.fromkeys(str(item.row["error_message"]) for item in group if item.row.get("error_message")))
        rows.append(DeepOccurrence(
            entity=first.target, object_name=f"{first.label}（{first.target.display_ref}）", count=len(group),
            first_utc=first.stamp.isoformat(), last_utc=last.stamp.isoformat(), subobject_id=first.operation,
            detail=f"由 {'、'.join(actors)} 发起" if actors else "", task_errors=errors,
            task_same_name_objects=same_name,
            task_failure_days=len({item.stamp.astimezone(BEIJING).date() for item in group}),
        ))
    return rows


def _normalized(source, items, target, kind, selector, metadata, value):
    first, last = items[0].stamp.isoformat(), items[-1].stamp.isoformat()
    identity = f"{source.record_id}|{target.stable_id}|{selector!r}|{first}"
    record_id = f"normalized-task-{hashlib.sha256(identity.encode()).hexdigest()[:20]}"
    return source.model_copy(update={
        "record_id": record_id, "entity": target, "selector": selector,
        "window": DeepWindow(start=first, end=last, sample_count=len(items), completeness=1),
        "value": value, "finding": True, "raw_pointer": f"derived/task.ndjson#{record_id}",
        "summary": f"该对象记录到 {len(items):,} 次任务失败。",
        "metadata": {
            "rule_id": selector["rule_id"], "analysis_normalized": True, "failed_tasks": [item.row for item in items],
            "coverage_complete": all(item.record.metadata.get("coverage_complete", True) for item in items),
            "occurrence_first_utc": first, "occurrence_last_utc": last,
            "input_pointers": list(dict.fromkeys(item.record.raw_pointer for item in items if item.record.raw_pointer)),
            "task_disposition": kind, **metadata,
        },
    })


def _case(items, kind, *, present=False, note=""):
    first = items[0]
    is_patch = first.method.casefold() in AUTO_TASKS
    title, meaning, advice = {
        "automatic": ("补丁库无法自动更新", PATCH_MEANING, PATCH_ADVICE) if is_patch else ("定时任务持续失败", AUTO_MEANING, TASK_ADVICE),
        "task_window": ("操作期间多项任务失败", WINDOW_MEANING, WINDOW_ADVICE),
        "manual": ("人工操作反复失败", MANUAL_MEANING, TASK_ADVICE),
    }[kind]
    target = first.record.entity if kind == "task_window" else first.target
    group = first.stamp.isoformat() if kind == "task_window" else first.operation
    occurrences = _case_rows(items, kind)
    for row in occurrences:
        row.recovery_note = note
    return _normalized(first.record, items, target, kind,
        {"rule_id": "TASK-DEEP-001", "task_type": f"{kind}:{group}"},
        {"task_title": title, "task_meaning": meaning, "task_advice": advice, "task_present": present,
         "task_operation_count": len({item.operation for item in items})},
        {"failed_count": len(items), "task_occurrences": [row.model_dump(mode="json") for row in occurrences]},
    )


def _migration_cases(items, event_samples, assign):
    if not items:
        return []
    by_vm = defaultdict(list)
    vms = {}
    names = defaultdict(dict)
    for sample in event_samples:
        refs = [row for row in sample.get("resolved_entities", ()) if row.get("type", "").removeprefix("vim.") == "VirtualMachine"]
        for ref in refs:
            entity = DeepEntity.model_validate(ref)
            vms.setdefault(entity.stable_id, entity)
            names[entity.display_ref][entity.stable_id] = entity
        if len(refs) == 1 and matches_event("COMPUTE-DEEP-001", sample) and not vm_power_operation(sample):
            if stamp := event_time(sample):
                by_vm[refs[0]["stable_id"]].append((stamp, sample))
    pending = defaultdict(list)
    claimed = set()
    targets = {}
    for item in items:
        target = vms.get(item.object_id)
        if target is None and item.row.get("entity_type") == "VirtualMachine" and item.row.get("entity_id"):
            target = item.target
        if target is None and not item.row.get("entity_id") and len(names[item.name]) == 1:
            target = next(iter(names[item.name].values()))
        if target is None:
            assign(item, "migration", "已识别迁移任务，资料不足以核实同一虚拟机")
            continue
        possible = [(stamp, sample) for stamp, sample in by_vm[target.stable_id]
                    if id(sample) not in claimed and abs((stamp - item.stamp).total_seconds()) <= 2]
        if len(possible) == 1:
            sample = possible[0][1]
            claimed.add(id(sample))
            assign(item, "migration", "同一虚拟机、两秒内唯一迁移失败事件，使用事件计数",
                   related_pointer=next(iter(sample.get("input_pointers", ())), None))
        else:
            targets[target.stable_id] = target
            pending[target.stable_id].append(item)
            assign(item, "migration", "迁移失败任务按虚拟机进入迁移检查")
    records = []
    for vm_id, group in pending.items():
        latest = group[-1]
        reason = failure_reason({"message": latest.row.get("error_message", "")})
        records.append(_normalized(group[0].record, group, targets[vm_id], "migration",
            {"rule_id": "COMPUTE-DEEP-001", "operation": "migration"},
            {"operation": "migration", "failure_reason": reason}, len(group)))
    return records


def prepare_task_inputs(dataset, *, event_samples=()):
    sources, kept = [], []
    for record in dataset.records:
        if record.metadata.get("rule_id") == "TASK-DEEP-001" and isinstance(record.metadata.get("failed_tasks"), list):
            sources.append(record)
        else:
            kept.append(record)
    if not sources:
        return dataset, [], {}
    window = grading_window(dataset)
    end = window[1] if window else None
    items, assignments, seen = [], [], set()
    counts = Counter()

    def assign(item, kind, basis, **extra):
        counts[kind] += 1
        assignments.append({
            "classification": kind, "basis": basis, "source_pointer": item.record.raw_pointer,
            "source_index": item.index, "task_key": item.row.get("task_key"), "operation": item.method,
            "target": item.name or None, "timestamp": item.stamp.isoformat(), **extra,
        })

    for source in sources:
        for index, raw in enumerate(source.metadata["failed_tasks"], 1):
            row = raw if isinstance(raw, dict) else {}
            if (key := row.get("task_key")) and key in seen:
                continue
            if key:
                seen.add(key)
            operation, stamp = _operation(row), instant(row.get("timestamp"))
            if not operation or not stamp:
                counts["unidentified"] += 1
                assignments.append({"classification": "unidentified", "basis": "任务类型或时间资料不足",
                                    "source_pointer": source.raw_pointer, "source_index": index, "task_key": key})
            elif window and grading_exclusion(stamp, window):
                counts["outside_window"] += 1
                assignments.append({"classification": "outside_window", "basis": "发生在分析时间范围外",
                                    "source_pointer": source.raw_pointer, "source_index": index, "task_key": key})
            else:
                name = str(row.get("entity") or "").strip()
                items.append(Failure(source, index, row, stamp, *operation, name, str(row.get("entity_id") or name)))
    items.sort(key=lambda item: item.stamp)
    automatic, migration, other = defaultdict(list), [], []
    for item in items:
        initiator = item.row.get("initiator_type")
        auto = initiator in {"schedule", "system"} or (not initiator and item.method.casefold() in AUTO_TASKS)
        if migration_task(item.method):
            migration.append(item)
        elif auto:
            automatic[item.operation, item.object_id].append(item)
        else:
            other.append(item)

    cases = _migration_cases(migration, event_samples, assign)
    for group in automatic.values():
        days = len({item.stamp.astimezone(BEIJING).date() for item in group})
        if days == 1:
            for item in group:
                assign(item, "automatic", "仅在 1 个日期失败，留在工程师视图", report_visible=False)
            continue
        recent = bool(end and end - group[-1].stamp <= timedelta(days=7))
        present = days >= 3 and recent and bool(group[0].object_id)
        basis = f"{days} 个不同日期失败" + ("，最近一次在 7 天内" if recent else "，最近 7 天没有记录到失败")
        for item in group:
            assign(item, "automatic", basis)
        cases.append(_case(group, "automatic", present=present, note="" if present else basis))

    windows = []
    for item in other:
        if not windows or item.stamp - windows[-1][-1].stamp > timedelta(minutes=60):
            windows.append([])
        windows[-1].append(item)
    manual = defaultdict(list)
    for group in windows:
        if len(group) >= 5 and len({item.operation for item in group}) >= 2:
            for item in group:
                assign(item, "task_window", "同一时段相邻失败间隔不超过 60 分钟")
            cases.append(_case(group, "task_window", note="失败集中在一个操作时段"))
        else:
            for item in group:
                if item.object_id:
                    manual[item.operation, item.object_id].append(item)
                else:
                    assign(item, "object_unavailable", "有任务类型和时间，缺少可确认的同一对象")
    for group in manual.values():
        days = len({item.stamp.astimezone(BEIJING).date() for item in group})
        recent = bool(end and end - group[-1].stamp <= timedelta(days=7))
        present = len(group) >= 3 and days >= 2 and recent
        basis = f"{len(group)} 次失败，分布在 {days} 个日期" + ("，最近一次在 7 天内" if recent else "，最近 7 天没有记录到失败")
        for item in group:
            assign(item, "manual", basis)
        if len(group) >= 3:
            cases.append(_case(group, "manual", present=present, note="" if present else basis))

    incomplete = bool(counts["unidentified"] or counts["object_unavailable"])
    if not any(record.metadata["rule_id"] == "TASK-DEEP-001" for record in cases):
        for record in sources:
            complete = not incomplete and not record.metadata.get("collection_degraded")
            kept.append(record.model_copy(update={
                "finding": False,
                "window": record.window.model_copy(update={"completeness": 0}) if not complete else record.window,
            }))
    diagnostics = {
        "action": "analysis.task_failure_groups", "status": "partial" if incomplete else "ok",
        "classifications": dict(counts), "unidentified_count": counts["unidentified"], "outside_window_count": counts["outside_window"],
        "operation_target_groups": len(automatic) + len(manual), "repeated_groups": sum(row.metadata["rule_id"] == "TASK-DEEP-001" for row in cases),
        "assignments": assignments,
    }
    return dataset.model_copy(update={"records": [*kept, *cases], "collection_log": [*dataset.collection_log, diagnostics]}), cases, diagnostics
