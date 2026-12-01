"""Normalized evidence shared by readers, planning and the simulator."""
from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt, PositiveInt, field_validator

from vstacklens.vsan_expansion.executor.insurance import normalize_address

FULL = "evacuateAllData"
ACCESS = "ensureObjectAccessibility"
Migration = Literal["evacuateAllData", "ensureObjectAccessibility"]
MODES = {FULL: "全量迁移", ACCESS: "确保可访问"}
SERIAL_PLACEHOLDERS = {"unavailable", "not available", "unknown", "n/a"}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def digest(value) -> str:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()


def supported_version(value: str | None) -> bool:
    return bool(value and re.fullmatch(r"(?:7\.0(?:\.[0-3](?:\.\d+)*[a-z]?)?|8\.0\.3(?:\.\d+)*[a-z]?)", value))


def node_uuid_issue(values: list[str | None]) -> str | None:
    nodes = [value.strip().casefold() for value in values if value and value.strip()]
    if len(set(nodes)) != len(nodes):
        return "集群内 vSAN 节点 UUID 重复"
    if not values or len(nodes) != len(values):
        return "集群内 vSAN 节点 UUID 未读全"
    return None


class Data(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, validate_assignment=True)


class Evidence(Data):
    source: str
    state: Literal["read", "missing", "error"] = "read"
    read_at: str = Field(default_factory=now)
    generated_at: str | None = None
    reason: str = ""


class Certificate(Data):
    sha256: str
    sha1: str | None = None
    read_at: str
    source: str
    verified: bool


class Partition(Data):
    number: NonNegativeInt
    kind: str
    start_sector: NonNegativeInt | None = None
    end_sector: NonNegativeInt | None = None


class Disk(Data):
    name: str | None = None
    device_uuid: str | None = None
    vsan_uuid: str | None = None
    serial: str | None = None
    model: str | None = None
    capacity: PositiveInt | None = None
    media: Literal["ssd", "hdd"] | None = None
    role: Literal["cache", "capacity"] | None = None
    group_id: str | None = None
    present: bool | None = None
    state: Literal["healthy", "failed", "pdl", "missing"] | None = None
    health: str | None = None
    operational: list[str] | None = None
    partitions: list[Partition] | None = None
    partition_format: str | None = None
    path: str | None = None
    occupied: bool | None = None
    usage: list[str] | None = None
    eligible: bool | None = None
    qualification: str | None = None
    qualification_reason: str | None = None
    location: list[str] | None = None
    locator_supported: bool | None = None
    locator_on: bool | None = None
    hcl_supported: bool | None = None
    conflicts: list[str] = Field(default_factory=list)

    @field_validator("serial", mode="before")
    @classmethod
    def normalize_serial(cls, value):
        if isinstance(value, str):
            value = value.strip()
            if not value or value.casefold() in SERIAL_PLACEHOLDERS:
                return None
        return value

    @property
    def slot(self) -> str | None:
        if self.location and len(self.location) == 1 and "location" not in self.conflicts and self.location[0].strip():
            return self.location[0]
        return None

    def identity(self) -> dict:
        return {"name": self.name, "device_uuid": self.device_uuid, "serial": self.serial}

    @property
    def has_device_identity(self) -> bool:
        return bool(self.name and self.device_uuid)

    def same_device(self, other: Disk) -> bool:
        return (self.has_device_identity and self.name == other.name and self.device_uuid == other.device_uuid
                and (self.serial is None or other.serial is None or self.serial == other.serial))

    def shares_identifier(self, other: Disk) -> bool:
        return any(value and value == getattr(other, key) for key, value in self.identity().items())


class DiskGroup(Data):
    id: str
    cache: str
    members: list[str]
    all_flash: bool | None = None
    efficiency: Literal["none", "compression", "dedup_compression"] | None = None
    mounted: bool | None = None


class Estimate(Data):
    feasible: bool | None = None
    bytes_to_move: NonNegativeInt | None = None
    free_after: NonNegativeInt | None = None
    below_reserve: bool | None = None
    degraded: list[str] | None = None
    single_copy: list[str] | None = None
    eta_seconds: NonNegativeInt | None = None
    reason: str = ""
    source: str
    generated_at: str | None = None
    result_status: str | None = None

    @property
    def risk(self) -> dict:
        excluded = {"generated_at", "eta_seconds"}
        if self.result_status is None:
            excluded.add("result_status")
        return self.model_dump(mode="json", exclude=excluded)


class Host(Data):
    id: str
    name: str
    uuid: str | None = None
    vsan_node_uuid: str | None = None
    vsan_cluster_uuid: str | None = None
    version: str | None = None
    build: str | None = None
    direct_certificate: Certificate | None = None
    connected: bool | None = None
    maintenance: bool | None = None
    maintenance_mode: str | None = None
    maintenance_since: str | None = None
    lockdown: str | None = None
    nested: bool | None = None
    running_vms: list[str] | None = None
    vm_migration_possible: bool | None = None
    disks: list[Disk] | None = None
    groups: list[DiskGroup] | None = None
    auto_claim: bool | None = None
    estimates: dict[Migration, Estimate] = Field(default_factory=dict)

    def disk(self, name: str | None) -> Disk | None:
        matches = [d for d in self.disks or [] if name and d.name == name]
        return matches[0] if len(matches) == 1 else None

    def group(self, group_id: str | None) -> DiskGroup | None:
        matches = [g for g in self.groups or [] if g.id == group_id]
        return matches[0] if len(matches) == 1 else None


class HealthItem(Data):
    name: str
    status: str
    id: str = ""
    affected: list[str] | None = None


class DiskDependency(Data):
    """Complete component coverage for one exact target and collection."""

    disk_uuid: str
    without_healthy_copy: list[str] | None = None
    degraded_only_by_target: list[str] | None = None
    complete: bool
    source: str
    objects: dict = Field(default_factory=dict)
    unresolved: list[str] = Field(default_factory=list)


class Sync(Data):
    objects: NonNegativeInt | None = None
    bytes: NonNegativeInt | None = None
    eta_seconds: NonNegativeInt | None = None

    @property
    def idle(self) -> bool:
        return self.objects == self.bytes == 0

    @property
    def busy(self) -> bool:
        return any(value is not None and value > 0 for value in (self.objects, self.bytes))


class Snapshot(Data):
    schema_version: Literal[1] = 1
    origin: Literal["live", "simulation"]
    address: str
    instance_uuid: str | None = None
    certificate: Certificate | None = None
    vcenter_version: str | None = None
    vcenter_build: str | None = None
    cluster_id: str
    cluster_name: str
    captured_at: str = Field(default_factory=now)
    hosts: list[Host] | None = None
    vsan_enabled: bool | None = None
    architecture: Literal["OSA", "ESA"] | None = None
    vxrail: bool | None = None
    stretched: bool | None = None
    two_node: bool | None = None
    efficiency: Literal["none", "compression", "dedup_compression"] | None = None
    repair_delay_minutes: NonNegativeInt | None = None
    health_color: str | None = None
    health: list[HealthItem] | None = None
    partitioned: bool | None = None
    sync: Sync | None = None
    inaccessible: NonNegativeInt | None = None
    degraded: NonNegativeInt | None = None
    degraded_ids: list[str] | None = None
    policy_noncompliant: list[str] | None = None
    policy_scope: str | None = None
    capacity_total: PositiveInt | None = None
    capacity_free: NonNegativeInt | None = None
    drs: str | None = None
    ha_enabled: bool | None = None
    ha_admission: bool | None = None
    dependencies: list[DiskDependency] = Field(default_factory=list)
    evidence: dict[str, Evidence] = Field(default_factory=dict)
    observations: dict = Field(default_factory=dict)

    def host(self, host_id: str) -> Host | None:
        matches = [h for h in self.hosts or [] if h.id == host_id]
        return matches[0] if len(matches) == 1 else None

    def dependency(self, disk: Disk | None) -> DiskDependency | None:
        if self.origin == "live" and self.vsan_node_issue:
            return None
        matches = [d for d in self.dependencies if disk and d.disk_uuid == disk.vsan_uuid]
        return matches[0] if len(matches) == 1 and matches[0].complete else None

    @property
    def vsan_node_issue(self) -> str | None:
        return node_uuid_issue([host.vsan_node_uuid for host in self.hosts or []])

    @property
    def environment(self) -> tuple[str, str, str]:
        return normalize_address(self.address), (self.instance_uuid or "").strip().casefold(), self.cluster_id


class Approval(Data):
    confirmed: bool = False
    party: Literal["客户", "工程师"] = "工程师"
    by: str = ""
    at: str | None = None
    note: str = ""
    context: str | None = None
    name_source: Literal["明确填写", "取自设置"] | None = None

    def valid(self, context: str | None = None) -> bool:
        if not self.confirmed or not self.by.strip() or not self.at or (context is not None and self.context != context):
            return False
        try:
            return datetime.fromisoformat(self.at).tzinfo is not None
        except ValueError:
            return False


class Finding(Data):
    code: str
    title: str
    grade: Literal["block", "confirm", "pass"]
    current: str
    requirement: str
    impact: str
    remedy: str
    unavailable: bool = False
    detail: dict = Field(default_factory=dict)

    @property
    def label(self) -> str:
        grade = {"block": "阻断", "confirm": "需确认", "pass": "通过"}[self.grade]
        return f"未能检查 · {grade}" if self.unavailable else grade

    @property
    def context(self) -> str:
        return digest(self.model_dump(mode="json"))


def size(value: int | None) -> str:
    return "未读到" if value is None else f"{value / 1024**3:,.1f} GiB"
