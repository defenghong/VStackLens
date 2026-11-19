from __future__ import annotations

import json
import os
import re
from pathlib import Path
from uuid import uuid4

from ..model import Snapshot, clean, now, digest


def read_json(path: str | Path) -> dict:
    with Path(path).open(encoding="utf-8-sig") as stream:
        result = json.load(stream)
    if not isinstance(result, dict):
        raise ValueError("文件顶层必须是 JSON 对象")
    return clean(result)


def write_json(path: str | Path, value: dict) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + "." + uuid4().hex + ".tmp")
    try:
        temporary.write_text(json.dumps(clean(value), ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    return target


class Repository:
    def __init__(self, root: Path | None = None):
        local = os.environ.get("LOCALAPPDATA")
        if root is None and not local:
            raise RuntimeError("未设置 LOCALAPPDATA；请明确指定本模块的数据目录")
        self.root = root or Path(local) / "VStackLens" / "vsan-expansion"
        self.root.mkdir(parents=True, exist_ok=True)

    @property
    def operator(self) -> str:
        file = self.root / "settings.json"
        return str(read_json(file).get("operator") or os.environ.get("USERNAME", "工程师")) if file.exists() else os.environ.get("USERNAME", "工程师")

    def save_operator(self, name: str) -> None:
        settings = self.settings()
        settings["operator"] = name.strip() or os.environ.get("USERNAME", "工程师")
        write_json(self.root / "settings.json", settings)

    def settings(self) -> dict:
        path = self.root / "settings.json"
        return read_json(path) if path.exists() else {}

    @property
    def read_timeout(self) -> int:
        return max(5, min(300, int(self.settings().get("read_timeout", 15))))

    def save_read_timeout(self, seconds: int) -> None:
        if not 5 <= seconds <= 300:
            raise ValueError("读取超时必须为 5～300 秒")
        settings = self.settings()
        settings["read_timeout"] = int(seconds)
        write_json(self.root / "settings.json", settings)

    @property
    def allowed_vcenters(self) -> list[dict]:
        return list(self.settings().get("allowed_vcenters", []))

    def save_allowed_vcenters(self, entries: list[dict]) -> None:
        from ..executor.insurance import normalize_address
        normalized = []
        seen = set()
        for row in entries:
            address = normalize_address(str(row.get("address", "")))
            instance = str(row.get("instance_uuid", "")).strip().lower()
            if not instance:
                raise ValueError("每条允许执行记录都必须填写 vCenter instanceUuid")
            if (address, instance) not in seen:
                normalized.append({"address": address, "instance_uuid": instance})
                seen.add((address, instance))
        settings = self.settings()
        settings["allowed_vcenters"] = normalized
        write_json(self.root / "settings.json", settings)

    @property
    def task_timeouts(self) -> dict:
        defaults = {"add_host": 300, "maintenance": 900, "dvs": 300, "move_host": 300, "disk_group": 1800, "other": 300, "readback": 30}
        stored = self.settings().get("task_timeouts", {})
        return {key: int(stored.get(key, value)) for key, value in defaults.items()}

    def save_task_timeouts(self, values: dict) -> None:
        current = self.task_timeouts
        for key, value in values.items():
            if key not in current or not isinstance(value, int) or not 1 <= value <= 86400:
                raise ValueError("任务超时类型无效，或超时不在 1～86400 秒范围内")
            current[key] = value
        settings = self.settings()
        settings["task_timeouts"] = current
        write_json(self.root / "settings.json", settings)

    def put_snapshot(self, snapshot: Snapshot | dict) -> str:
        value = snapshot.to_dict() if isinstance(snapshot, Snapshot) else clean(snapshot)
        Snapshot.from_dict(value)
        snapshot_id = digest(value)
        path = self.root / "snapshots" / f"{snapshot_id}.json"
        if not path.exists():
            write_json(path, value)
        return snapshot_id

    def load_snapshot(self, snapshot_id: str) -> Snapshot:
        if not re.fullmatch(r"[0-9a-f]{64}", str(snapshot_id)):
            raise ValueError("无效的快照编号")
        value = read_json(self.root / "snapshots" / f"{snapshot_id}.json")
        if digest(value) != snapshot_id:
            raise ValueError("快照内容与编号不一致")
        return Snapshot.from_dict(value)

    def snapshot_value(self, value: dict) -> Snapshot:
        """Accept batch-one inline snapshots and batch-two immutable references."""
        if isinstance(value, dict) and "snapshot_id" in value:
            return self.load_snapshot(value["snapshot_id"])
        return Snapshot.from_dict(value)

    def _snapshot_references(self, value):
        if isinstance(value, dict):
            if value.get("schema_version") == 1 and isinstance(value.get("reads"), dict):
                return {"snapshot_id": self.put_snapshot(value)}
            return {key: self._snapshot_references(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._snapshot_references(item) for item in value]
        return value

    def _resolve_snapshots(self, value):
        if isinstance(value, dict):
            if set(value) == {"snapshot_id"}:
                return self.load_snapshot(value["snapshot_id"]).to_dict()
            return {key: self._resolve_snapshots(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._resolve_snapshots(item) for item in value]
        return value

    def save_execution_state(self, record_id: str, state: dict) -> Path:
        self._valid_id(record_id)
        return write_json(self.root / "executions" / f"{record_id}.json", {"schema_version": 1, "record_id": record_id,
            "saved_at": now(), "state": self._snapshot_references(clean(state))})

    def load_execution_state(self, record_id: str, *, resolve_snapshots: bool = True) -> dict:
        self._valid_id(record_id)
        value = read_json(self.root / "executions" / f"{record_id}.json")
        if value.get("schema_version") != 1 or value.get("record_id") != record_id:
            raise ValueError("执行记录格式或编号不一致")
        state = value["state"]
        return self._resolve_snapshots(state) if resolve_snapshots else state

    def save_archive(self, snapshot: Snapshot, path: Path | None = None) -> Path:
        return write_json(path or self.root / "archives" / f"{uuid4().hex}.json", snapshot.to_dict())

    def save_plan(self, value: dict, path: Path | None = None) -> Path:
        self._valid_id(value['id'])
        return write_json(path or self.root / "plans" / f"{value['id']}.json", {**value, "saved_at": now()})

    def record(self, record_id: str, event: str, value: dict) -> Path:
        self._valid_id(record_id)
        path = self.root / "records" / f"{record_id}.json"
        document = read_json(path) if path.exists() else {"id": record_id, "created_at": now(), "events": []}
        document["events"].append({"at": now(), "event": event, "data": self._snapshot_references(clean(value))})
        return write_json(path, document)

    @staticmethod
    def _valid_id(value: str) -> None:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value):
            raise ValueError("无效的方案／记录标识")

    def records(self) -> list[dict]:
        folder = self.root / "records"
        rows = [read_json(p) for p in folder.glob("*.json")] if folder.exists() else []
        return sorted(rows, key=lambda row: row["created_at"], reverse=True)
