"""Read-only projection of completed or in-progress local VMware execution journals."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import re

from vstacklens.vsan_expansion.executor.insurance import normalize_address
from vstacklens.vsan_expansion.model import Snapshot, digest
from vstacklens.vsan_expansion.store.repository import read_json


@dataclass(frozen=True, slots=True)
class OperationRecord:
    feature: str
    id: str
    operation: str
    target: str
    progress: str
    status: str
    tone: str
    timestamp: datetime


_STATUS = {
    "completed": ("已完成", "success"),
    "rolled_back": ("已撤销", "neutral"),
    "running": ("进行中", "P3"),
    "waiting_confirmation": ("待核实", "P2"),
    "waiting_manual": ("待核实", "P2"),
    "waiting_exit": ("等待单独退出维护", "P2"),
    "awaiting_exit": ("等待单独退出维护", "P2"),
    "uncertain": ("待核实", "P2"),
    "reconfirm": ("待核实", "P2"),
    "awaiting_swap": ("等待现场换盘", "P2"),
    "awaiting_new_disk": ("等待新盘核验", "P2"),
    "awaiting_remove_review": ("等待人工移盘复核", "P2"),
    "removal_handoff": ("已记录人工移盘交接", "P3"),
    "requested_stop": ("分段暂停", "neutral"),
    "paused": ("已暂停", "neutral"),
    "blocked": ("当前受阻", "P2"),
    "failed": ("执行失败", "P1"),
    "read_failed": ("读取失败", "P2"),
    "ready": ("准备就绪", "neutral"),
}


def _timestamp(value):
    stamp = datetime.fromisoformat(value)
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)


def _project_record(feature, identifier, operation, target, status, step, step_name, at):
    caption, tone = _STATUS.get(status, (status, "neutral"))
    progress = "全部完成" if status == "completed" else ""
    if status != "completed" and isinstance(step, int) and step > 0:
        progress = f"第 {step} 步" + (f" · {step_name}" if step_name else "")
    return OperationRecord(feature, identifier, operation, target, progress, caption, tone, _timestamp(at))


def _expansion(root, path, address):
    data = read_json(path)
    if data.get("schema_version") != 1 or data.get("record_id") != path.stem:
        return None
    state = data["state"]
    if state.get("mode") != "live" or state.get("simulation") is not False:
        return None
    snapshot = state.get("baseline") or state.get("snapshot") or {}
    if "snapshot_id" in snapshot:
        key = snapshot["snapshot_id"]
        if not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{64}", key):
            return None
        snapshot = read_json(root / "snapshots" / f"{key}.json")
        if digest(snapshot) != key:
            return None
    origin = snapshot.get("origin") or {}
    saved_address = origin.get("vcenter") or Snapshot.from_dict(snapshot).get("vc.about", {}).get("address")
    if normalize_address(saved_address or "") != address:
        return None
    plan = state.get("plan") or {}
    target = " · ".join(filter(None, ((plan.get("target") or {}).get("name"), plan.get("new_host"))))
    step = state.get("current_step")
    step_name = next((item.get("action") for item in state.get("steps", [])
                      if item.get("number") == step), None) or state.get("current_substep")
    return _project_record("vsan_expansion", path.stem, "vSAN 主机扩容", target,
                      state["status"], step, step_name, data["saved_at"])


def _disk(path, address):
    from vstacklens.disk_maintenance.model import digest as plan_digest

    data = read_json(path)
    plan = data["plan"]
    baseline = plan["baseline"]
    if (data.get("schema_version") != 1 or data.get("id") != path.stem
            or baseline.get("origin") != "live" or normalize_address(baseline["address"]) != address
            or plan_digest(plan) != data.get("plan_digest")):
        return None
    if data.get("status") == "ready" and not data.get("steps"):
        return None
    from vstacklens.disk_maintenance.planning.plan import STEPS

    host_id = plan.get("host_id")
    host = next((host.get("name") for host in baseline.get("hosts") or [] if host.get("id") == host_id), None)
    target = " · ".join(filter(None, (baseline.get("cluster_name"), host or host_id, plan.get("disk_name"))))
    step = data.get("step")
    stamps = [data["created_at"]]
    stamps.extend(event["at"] for event in data.get("events") or [] if event.get("at"))
    for item in (data.get("steps") or {}).values():
        stamps.extend(value for value in (item.get("started_at"), item.get("ended_at")) if value)
    return _project_record("disk_maintenance", path.stem, "磁盘维护 · 换盘", target,
                      data["status"], step, STEPS.get(step), max(stamps, key=_timestamp))


def recent_operations(vcenter_address: str) -> list[OperationRecord]:
    """Read the five newest real execution records for the given vCenter."""
    local = os.environ.get("LOCALAPPDATA")
    if not local or not vcenter_address:
        return []
    try:
        address = normalize_address(vcenter_address)
    except ValueError:
        return []
    app_root = Path(local) / "VStackLens"
    expansion = app_root / "vsan-expansion"
    disk = app_root / "disk-maintenance"
    rows = []
    # Both journals use the modules' existing JSON reader. Constructing a
    # Repository would create its directories even for an empty query.
    for directory, id_pattern, read in (
        (expansion / "executions", r"[A-Za-z0-9_-]{1,80}", lambda path: _expansion(expansion, path, address)),
        (disk / "records", r"[a-f0-9]{32}", lambda path: _disk(path, address)),
    ):
        for path in directory.glob("*.json"):
            if not re.fullmatch(id_pattern, path.stem):
                continue
            try:
                row = read(path)
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                continue
            if row is not None:
                rows.append(row)
    return sorted(rows, key=lambda row: row.timestamp, reverse=True)[:5]
