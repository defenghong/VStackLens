from __future__ import annotations

from typing import Literal
from uuid import uuid4

from pydantic import Field

from ..model import Approval, Data, Disk, Estimate, Snapshot, digest, now
from ..planning import Plan


class StepRecord(Data):
    started_at: str
    ended_at: str | None = None
    before: Snapshot
    after: Snapshot | None = None
    note: str = ""


class MaintenanceCapacityReview(Data):
    comparison: dict
    approval: Approval


class Run(Data):
    schema_version: Literal[1] = 1
    id: str = Field(default_factory=lambda: uuid4().hex)
    operator: str
    plan: Plan
    plan_digest: str
    scenario: str
    created_at: str = Field(default_factory=now)
    phase: Literal["execute", "undo"] = "execute"
    status: str = "ready"
    message: str = ""
    step: int = 1
    steps: dict[str, StepRecord] = Field(default_factory=dict)
    calls: list[dict] = Field(default_factory=list)
    events: list[dict] = Field(default_factory=list)
    new_disk: Disk | None = None
    new_approval: Approval = Field(default_factory=Approval)
    new_risks: dict[str, Approval] = Field(default_factory=dict)
    locate_new: bool = False
    swap: Approval = Field(default_factory=Approval)
    exit_approval: Approval = Field(default_factory=Approval)
    undo_approval: Approval = Field(default_factory=Approval)
    maintenance_owned: bool = False
    conditions: dict = Field(default_factory=dict)
    updated_risks: dict[str, Approval] = Field(default_factory=dict)
    conditions_approval: Approval = Field(default_factory=Approval)
    last_read: Snapshot | None = None
    acceptance: dict | None = None
    preflight_round: str | None = None
    maintenance_lost: bool = False
    approved_estimate: Estimate | None = None
    condition_review: dict | None = None
    maintenance_capacity_review: MaintenanceCapacityReview | None = None
    removal_review: dict | None = None

    @classmethod
    def new(cls, plan: Plan, operator: str, scenario: str):
        return cls(plan=plan, plan_digest=digest(plan), operator=operator, scenario=scenario,
                   conditions=plan.estimate_context(plan.baseline))

    def done(self, step: int, *, phase="execute") -> bool:
        row = self.steps.get(phase + ":" + str(step))
        return bool(row and row.ended_at)

    def note(self, event, **details):
        self.events.append({"at": now(), "event": event, **details})
