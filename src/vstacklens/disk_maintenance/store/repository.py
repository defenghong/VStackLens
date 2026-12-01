"""Local journals and simulated device state, saved with atomic replacement."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import re

from vstacklens.vsan_expansion.store.repository import read_json, write_json

from ..model import digest, normalize_address


class Repository:
    def __init__(self, root: Path | None = None):
        local = os.environ.get("LOCALAPPDATA")
        if root is None and not local:
            raise RuntimeError("未设置 LOCALAPPDATA，请明确指定磁盘维护数据目录")
        self.root = Path(root) if root is not None else Path(local) / "VStackLens" / "disk-maintenance"
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, folder: str, record_id: str, suffix=".json") -> Path:
        if not re.fullmatch(r"[a-f0-9]{32}", record_id):
            raise ValueError("无效的记录编号")
        return self.root / folder / (record_id + suffix)

    def settings(self):
        path = self.root / "settings.json"
        return read_json(path) if path.exists() else {}

    @property
    def operator(self):
        value = self.settings().get("operator") or os.environ.get("USERNAME") or "工程师"
        return str(value).lstrip("\ufeff").strip()

    @property
    def allowed_vcenters(self) -> list[tuple[str, str]]:
        return [(normalize_address(row["address"]), row["instance_uuid"].strip().casefold())
                for row in self.settings().get("allowed_vcenters", [])]

    def save_settings(self, operator: str, allowed_vcenters: list[tuple[str, str]]) -> Path:
        records = []
        for address, instance in allowed_vcenters:
            if not instance.strip():
                raise ValueError("允许清单须同时填写地址和 vCenter instanceUuid")
            records.append({"address": normalize_address(address), "instance_uuid": instance.strip().casefold()})
        return write_json(self.root / "settings.json", {"operator": operator.strip(), "allowed_vcenters": records})

    def save_run(self, record) -> Path:
        return write_json(self._path("records", record.id), record.model_dump(mode="json"))

    def load_run(self, record_id):
        from ..executor.state import Run
        raw = read_json(self._path("records", record_id))
        if digest(raw["plan"]) != raw["plan_digest"]:
            raise ValueError("执行记录里的已确认方案摘要不一致")
        record = Run.model_validate(raw)
        # Validate the stored digest before adding newly introduced defaults.
        record.plan_digest = digest(record.plan)
        if record.id != record_id:
            raise ValueError("记录编号不一致")
        return record

    def save_simulation(self, record_id, state):
        return write_json(self._path("simulations", record_id), state)

    def load_simulation(self, record_id):
        return read_json(self._path("simulations", record_id))

    def resource_history(self, plan_id):
        from ..executor.preflight import ResourceRound
        path = self._path("resource-checks", plan_id)
        if not path.exists():
            return []
        journal = read_json(path)
        if journal["plan_id"] != plan_id:
            raise ValueError("资源检查归属方案不一致")
        rounds = [ResourceRound.model_validate(row) for row in journal["rounds"]]
        if any(row.plan.id != plan_id for row in rounds):
            raise ValueError("资源检查轮次方案不一致")
        return rounds

    def load_resource_round(self, plan_id):
        history = self.resource_history(plan_id)
        return history[-1] if history else None

    def save_resource_history(self, plan_id, history):
        return write_json(self._path("resource-checks", plan_id),
                          {"plan_id": plan_id, "rounds": [row.model_dump(mode="json") for row in history]})

    @contextmanager
    def lock(self, record_id):
        """An OS file lock releases even if a rehearsal process is killed."""
        path = self._path("records", record_id, ".lock")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as stream:
            stream.seek(0)
            if os.name == "nt":
                import msvcrt
                try:
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise ValueError("另一进程正在使用该维护记录") from exc
                try:
                    yield
                finally:
                    stream.seek(0)
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    raise ValueError("另一进程正在使用该维护记录") from exc
                yield
