"""Password-free archive and rule result types; no VMware dependencies."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import hashlib
import json
import re
from typing import Any

from . import SCHEMA_VERSION


def now() -> str:
    return datetime.now(UTC).isoformat()


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()


def health_risk_items(rows):
    """Bind approvals to affected risk objects, not normal green counters."""
    def canonical(value):
        if isinstance(value, dict):
            return {k: canonical(v) for k, v in value.items()}
        if isinstance(value, list):
            result = [canonical(v) for v in value]
            return sorted(result, key=digest) if all(isinstance(v, dict) for v in result) else result
        return value
    result = []
    for row in rows:
        if row.get("status") in ("green", "skipped", "info"):
            continue
        item = {"id": row.get("id"), "name": row.get("name"), "status": row.get("status")}
        if str(row.get("id", "")).split(".")[-1] != "hcldbuptodate":
            item["details"] = canonical(row.get("details"))
        result.append(item)
    return sorted(result, key=digest)


SECRET_KEYS = {"password", "pwd", "secret", "token", "cookie", "sessionid", "licensekey", "authorization", "credential", "rootpassword", "vcenterpassword", "newhostpassword", "apikey", "sessiontoken"}


def clean(value: Any, secrets: tuple[str, ...] = ()) -> Any:
    """Defense in depth, including faults which may echo supplied credentials."""
    if isinstance(value, dict):
        return {str(k): clean(v, secrets) for k, v in value.items()
                if re.sub(r"[^a-z]", "", str(k).lower()) not in SECRET_KEYS}
    if isinstance(value, (tuple, list)):
        return [clean(v, secrets) for v in value]
    if isinstance(value, str):
        for secret in sorted((x for x in secrets if x), key=len, reverse=True):
            value = value.replace(secret, "[凭据已隐藏]")
        value = re.sub(r"(?i)(password|pwd|authorization|sessionid|cookie)\s*[:=]\s*[^\s,;]+", r"\1=[凭据已隐藏]", value)
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return str(value)


@dataclass
class Observation:
    sources: list[str]
    value: Any = None
    status: str = "ok"
    read_at: str = field(default_factory=now)
    error: str = ""
    explanation: str = ""


@dataclass
class Snapshot:
    origin: dict[str, Any] = field(default_factory=dict)
    reads: dict[str, Observation] = field(default_factory=dict)
    captured_at: str = field(default_factory=now)
    schema_version: int = SCHEMA_VERSION

    def get(self, key: str, default: Any = None) -> Any:
        item = self.reads.get(key)
        return item.value if item and item.status == "ok" and item.value is not None else default

    def known(self, key: str) -> bool:
        return key in self.reads and self.reads[key].status == "ok" and self.reads[key].value is not None

    def put(self, key: str, value: Any, *sources: str) -> None:
        self.reads[key] = Observation(list(sources), clean(value))

    def failed(self, key: str, sources: list[str], error: str, explanation: str = "读取失败，请检查权限、接口支持及连接") -> None:
        self.reads[key] = Observation(sources, status="error", error=error, explanation=explanation)

    def evidence(self, keys: list[str]) -> dict[str, Any]:
        return {k: asdict(self.reads[k]) if k in self.reads else {
            "status": "missing", "sources": [k], "error": "没有读取记录", "read_at": self.captured_at,
        } for k in keys}

    def to_dict(self) -> dict[str, Any]:
        return clean(asdict(self))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Snapshot:
        if value.get("schema_version") != SCHEMA_VERSION or not isinstance(value.get("reads"), dict):
            raise ValueError("不支持的存档格式：需要 schema_version=1 和 reads 对象")
        if not isinstance(value.get("origin", {}), dict):
            raise ValueError("存档 origin 必须是对象")
        reads = {}
        for key, row in value["reads"].items():
            if not isinstance(row, dict) or row.get("status") not in {"ok", "error"}:
                raise ValueError(f"存档读取项无效：{key}")
            if not isinstance(row.get("sources"), list) or not all(isinstance(s, str) for s in row["sources"]):
                raise ValueError(f"存档读取项缺少有效来源：{key}")
            reads[key] = Observation(**{k: v for k, v in row.items() if k in Observation.__dataclass_fields__})
        return cls(origin=clean(value.get("origin", {})), reads=reads,
                   captured_at=value.get("captured_at") or now())

    @property
    def failures(self) -> list[str]:
        return [k for k, v in self.reads.items() if v.status != "ok"]


@dataclass
class Finding:
    code: str
    title: str
    grade: str  # block, confirm, pass; unavailable is a display state of confirm.
    current: str
    requirement: str
    impact: str
    remedy: str
    object_name: str = ""
    unavailable: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return "未能检查" if self.unavailable and self.grade != "block" else {"block": "阻断", "confirm": "需确认", "pass": "通过"}[self.grade]

    @property
    def fingerprint(self) -> str:
        if self.code == "C-04":
            health = self.evidence.get("cluster.health", {}).get("value") or {}
            tests = health_risk_items(health.get("tests", []))
            try:
                stamp = datetime.fromisoformat(str(health.get("generated_at")).replace("Z", "+00:00"))
                stamp = stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp.astimezone(UTC)
                stale = (datetime.now(UTC) - stamp).total_seconds() > 86400
            except (ValueError, TypeError):
                stale = None
            return digest([self.code, self.grade, self.unavailable, tests, stale, self.evidence.get("cluster.health", {}).get("status")])
        if self.code == "C-09":
            capacity = self.evidence.get("cluster.capacity", {}).get("value") or {}
            percent = capacity.get("used_percent")
            return digest([self.code, self.grade, self.unavailable, capacity.get("total_bytes"), None if percent is None else percent >= 80])
        if self.code == "H-10":
            times = []
            for key in ("new.time", "vc.time"):
                try:
                    parsed = datetime.fromisoformat(str(self.evidence.get(key, {}).get("value")).replace("Z", "+00:00"))
                    times.append(parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC))
                except (ValueError, TypeError):
                    times.append(None)
            clock_bad = abs((times[0] - times[1]).total_seconds()) > 60 if all(times) else None
            base = self.evidence.get("new.base", {}).get("value") or {}
            base = {k: base.get(k) for k in ("ntp_servers", "ntpd_running", "ntpd_policy")}
            states = {k: (v.get("status"), v.get("error")) for k, v in self.evidence.items()}
            return digest([self.code, self.grade, self.unavailable, base, clock_bad, states])
        evidence = {}
        for key, row in self.evidence.items():
            value = row.get("value")
            if key.endswith(".identity") and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k not in ("name", "address")}
            if key == "new.ownership" and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k not in ("fault_domain", "cluster_vm_count")}
            evidence[key] = {"value": value, "status": row.get("status"), "error": row.get("error")}
        return digest([self.code, self.grade, self.current, self.unavailable, evidence])

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "label": self.label, "fingerprint": self.fingerprint}


def ordered(items: list[Finding]) -> list[Finding]:
    return sorted(items, key=lambda f: (0 if f.grade == "block" else 2 if f.unavailable else 1 if f.grade == "confirm" else 3, f.code))


def totals(items: list[Finding]) -> dict[str, int]:
    return {label: sum(f.label == label for f in items) for label in ("阻断", "需确认", "未能检查", "通过")}
