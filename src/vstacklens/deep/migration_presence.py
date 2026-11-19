"""Classify a failed migration using later evidence for the same VM."""
from __future__ import annotations

import re
from collections import defaultdict

from vstacklens.deep.collection_window import instant
from vstacklens.deep.event_collection import event_analysis_incomplete, event_time
from vstacklens.deep.event_rules import MIGRATION_SUCCESSES, event_message, event_types
from vstacklens.deep.presence import Presence, assess_presence


_SUCCESS = {item.casefold() for item in MIGRATION_SUCCESSES}
_TASK_METHODS = {"migrate", "migratevm", "relocate", "relocatevm", "storagemigrate", "storagemotion", "executevmotionlro"}
_REASONS = (
    (r"unable to access (?:the )?virtual machine configuration|unable to access file|(?:can(?:not|'t)|unable to) access (?:the )?(?:datastore|storage)", "无法访问虚拟机配置或存储文件"),
    (r"(?:destination|target) host.{0,100}(?:network (?:is )?unreachable|not reachable)|network is unreachable|no route to host", "目标主机网络不可达"),
    (r"insufficient (?:cpu|memory|resources)|not enough (?:cpu|memory|resources)", "目标资源不足"),
    (r"(?:migration|vmotion).{0,60}timed out|timed out.{0,60}(?:migration|vmotion)", "迁移操作超时"),
)


def migration_task(name):
    method = str(name or "").strip().casefold().rsplit(".", 1)[-1].removesuffix("_task")
    return method in _TASK_METHODS


def failure_reason(sample):
    message = event_message(sample)
    return next((text for pattern, text in _REASONS if re.search(pattern, message, re.I)), "")


class MigrationHistory:
    def __init__(self, dataset, samples, inspection_end):
        self.inspection_end = inspection_end
        self.successes = defaultdict(list)
        for sample in samples:
            if not (_SUCCESS & event_types(sample)) or (stamp := event_time(sample)) is None:
                continue
            targets = [obj for obj in sample.get("resolved_entities", []) if obj.get("type", "").removeprefix("vim.") == "VirtualMachine" and obj.get("stable_id")]
            if len({obj["stable_id"] for obj in targets}) == 1:
                pointer = next(iter(sample.get("input_pointers", [])), "")
                self.successes[targets[0]["stable_id"]].append((stamp, "迁移成功事件", pointer))
        for record in dataset.records:
            for row in record.metadata.get("successful_migrations", ()):
                stamp, vm_id = instant(row.get("timestamp")), row.get("entity_id")
                if stamp and vm_id:
                    self.successes[vm_id].append((stamp, "迁移任务成功", record.raw_pointer))
        event_history = next((row for row in reversed(dataset.collection_log) if row.get("action") == "event.history"), {})
        self.partial = bool(event_history and (
            event_analysis_incomplete(dataset, event_history) or event_history.get("skipped_count")
            or event_history.get("pagination_complete") is False
            or event_history.get("status") in {"partial", "degraded", "not_requested", "error"}
        ))

    def assess(self, vm_id, first, last):
        begin, failure = instant(first), instant(last)
        if not failure or not self.inspection_end:
            return Presence(None, "migration_time_unknown", begin, failure)
        proof = min((row for row in self.successes.get(vm_id, ()) if failure < row[0] <= self.inspection_end), default=None)
        if proof:
            stamp, source, pointer = proof
            return Presence(False, "migration_success_after_failure", begin, failure, {
                "success_utc": stamp.isoformat(), "source": source, "input_pointer": pointer,
            })
        if self.partial:
            return Presence(None, "migration_history_incomplete", begin, failure)
        recent = assess_presence("recent", (begin, failure), self.inspection_end)
        return Presence(True, "latest_recorded_migration_failed", begin, failure) if recent.present is True else recent
