"""Editable plan inputs and approvals bound to the displayed evidence."""
from __future__ import annotations

from typing import Literal
from uuid import uuid4

from pydantic import Field

from ..checks.rules import FAULT_STATES, finding, precheck
from ..model import ACCESS, FULL, Approval, Data, Disk, DiskGroup, Finding, Migration, Snapshot, digest, now

PREPARATION = {
    "PRE-01": (True, "备件已到现场，型号、容量、接口和介质已核对"),
    "PRE-02": (True, "变更窗口已批准，已告知冗余和性能影响"),
    "PRE-03": (True, "现场人员已核对服务器型号和盘位编号"),
    "PRE-04": (True, "确认热插拔或人工关开机换盘方式"),
    "PRE-05": (True, "确认迁移方式决策方及确认人"),
    "PRE-06": (False, "近期备份可用"),
    "PRE-07": (False, "旧盘按客户规定处理"),
    "PRE-08": (False, "坏盘硬件售后单号"),
}

REMOVE_ACTION = "noAction"
REMOVE_NOTE = "主机已在维护，数据已在第 3 步迁出，移盘不再迁移"
REMOVE_REVIEW_NOTE = "确保可访问不证明旧盘数据已全部迁出，移盘须人工复核交接"

STEPS = {
    1: "核对前置准备",
    2: "专项预检与迁移预估",
    3: "进入维护模式并等待迁移",
    4: "定位旧盘",
    5: "移出原磁盘组的目标容量盘",
    6: "现场换盘与设备观察",
    7: "重新扫描本主机存储",
    8: "核验新盘及分区",
    9: "将新盘加入原磁盘组",
    10: "等待重新同步与健康复测",
    11: "关闭定位灯与最终检查",
    12: "用户确认退出维护模式",
    13: "换盘后验收",
}


class Plan(Data):
    schema_version: Literal[1] = 1
    id: str = Field(default_factory=lambda: uuid4().hex)
    baseline: Snapshot
    scenario: str | None = None
    host_id: str = ""
    disk_name: str = ""
    migration: Migration | None = None
    replacement_method: Literal["hot_swap", "powered_off"] | None = None
    preparation: dict[str, Approval] = Field(default_factory=lambda: {k: Approval() for k in PREPARATION})
    risks: dict[str, Approval] = Field(default_factory=dict)
    migration_approval: Approval = Field(default_factory=Approval)

    def target(self):
        host = self.baseline.host(self.host_id)
        disk = host.disk(self.disk_name) if host else None
        group = host.group(disk.group_id) if disk else None
        return host, disk, group

    def binding(self) -> str:
        host, disk, group = self.target()
        disk_data = disk.model_dump(mode="json") if disk else None
        if disk_data and disk_data["partition_format"] is None:
            disk_data.pop("partition_format")
        return digest([self.baseline.environment, self.host_id, host.uuid if host else None,
                       disk_data if disk else self.disk_name,
                       group.model_dump(mode="json") if group else None, self.replacement_method])

    def estimate_context(self, snapshot: Snapshot) -> dict:
        host = snapshot.host(self.host_id)
        estimate = host.estimates.get(self.migration) if host else None
        return {
            "target": self.binding(),
            "migration": self.migration,
            "members": sorted([h.id, h.uuid or ""] for h in snapshot.hosts or []),
            "estimate": estimate.risk if estimate else None,
            "capacity_total": snapshot.capacity_total,
            "capacity_free": snapshot.capacity_free,
            "repair_delay_minutes": snapshot.repair_delay_minutes,
        }

    def risk_context(self, item: Finding) -> str:
        return digest([self.binding(), self.migration, item.context])

    def required_findings(self, snapshot: Snapshot | None = None) -> list[Finding]:
        return precheck(snapshot or self.baseline, self.host_id, self.disk_name, self.migration)

    def approval_errors(self, *, include_checks=True) -> list[str]:
        faults = []
        if self.replacement_method is None:
            faults.append("PRE-04 请选择热插拔或人工关开机")
        for key, (required, title) in PREPARATION.items():
            if required and not self.preparation.get(key, Approval()).valid(self.binding()):
                faults.append(f"{key} {title}")
        if not self.migration or not self.migration_approval.valid(digest(self.estimate_context(self.baseline))):
            faults.append("DP-01 迁移方式及其预估须由具名客户或工程师确认")
        if include_checks:
            for row in self.required_findings():
                if row.grade == "block" or (row.grade == "confirm" and not self.risks.get(row.code, Approval()).valid(self.risk_context(row))):
                    faults.append(f"{row.code} {row.label} · {row.title} · {row.current} · {row.remedy}")
                elif row.grade == "confirm" and row.code in {"DD-06", "DH-02"} and not self.risks[row.code].note.strip():
                    faults.append(f"{row.code} 请记录定位依据，或已有维护的发起人及原因")
        return list(dict.fromkeys(faults))

    def seal_input(self, operator: str, *, existing_contexts: bool = True) -> Plan:
        """Bind assertions supplied in the editable draft. Stale bindings stay stale."""
        plan = self.model_copy(deep=True)
        findings = {row.code: row for row in plan.required_findings()}
        for code, approval in plan.preparation.items():
            if code not in PREPARATION:
                raise ValueError(f"未知前置确认 {code}")
            stamp(approval, operator, plan.binding(), existing_contexts=existing_contexts)
        for code, approval in plan.risks.items():
            row = findings.get(code)
            if row is not None and row.grade == "confirm":
                stamp(approval, operator, plan.risk_context(row), existing_contexts=existing_contexts)
        stamp(plan.migration_approval, operator, digest(plan.estimate_context(plan.baseline)),
              existing_contexts=existing_contexts)
        return plan

    @property
    def path_kind(self) -> str:
        _, old, _ = self.target()
        return "坏盘更换" if old and old.state in FAULT_STATES else "计划内更换"

    def preview(self) -> dict:
        host, disk, group = self.target()
        return {
            "方式": self.path_kind if disk else None,
            "对象": {
                "集群": self.baseline.cluster_name, "主机": host.name if host else None,
                "盘": disk.identity() if disk else None, "原盘位": disk.slot if disk else None,
                "原磁盘组": group.id if group else None,
            },
            "新盘要求": replacement_requirements(disk, group),
            "迁移选项": {key: e.model_dump(mode="json") for key, e in host.estimates.items()} if host else {},
            "第 5 步移盘": self.removal_preview(),
            "步骤": STEPS,
        }

    def removal_preview(self):
        host = self.baseline.host(self.host_id)
        if not host or host.maintenance is None:
            return {"objectAction": None, "说明": "先核对目标主机维护状态"}
        if host.maintenance is True:
            return {"objectAction": None, "说明": "主机已在维护，缺少本记录发起的全量迁移证明"}
        if self.migration == FULL:
            return {"objectAction": REMOVE_ACTION, "说明": REMOVE_NOTE + "。以第 3 步验证和现场读回为准"}
        if self.migration == ACCESS:
            return {"objectAction": None, "说明": REMOVE_REVIEW_NOTE}
        return {"objectAction": None, "说明": "先选择进入维护的迁移方式"}


def replacement_requirements(old: Disk | None, group: DiskGroup | None) -> dict:
    return {
        "minimum_bytes": old.capacity if old else None,
        "media": ("ssd" if group.all_flash else "hdd") if group and group.all_flash is not None else None,
        "original_group": group.id if group else None,
        "identity": "同一主机、身份不同、无占用、vSAN 资格单独检查",
    }


def stamp(approval: Approval, operator: str, context: str, *, existing_contexts: bool = True) -> Approval:
    if approval.confirmed:
        supplied = approval.by.lstrip("\ufeff").strip()
        approval.by = supplied or operator.strip()
        approval.name_source = approval.name_source or ("明确填写" if supplied else "取自设置")
        approval.at = approval.at or now()
        approval.context = approval.context if existing_contexts and approval.context else context
    return approval


def create_plan(snapshot: Snapshot, *, host_id="", disk_name="", scenario=None) -> Plan:
    return Plan(baseline=snapshot.model_copy(deep=True), host_id=host_id, disk_name=disk_name, scenario=scenario)
