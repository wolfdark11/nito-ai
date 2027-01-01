from datetime import datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.payload_validation import validate_json_payload


PlanAction = Literal[
    "asset_inventory",
    "configuration_audit",
    "web_application_audit",
    "web_security_headers",
    "report_generation",
    "active_testing",
]


class PlanStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")
    title: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=1000)
    action: PlanAction
    agent_id: str | None = None
    required_capabilities: list[str] = Field(default_factory=list, max_length=32)
    depends_on: list[str] = Field(default_factory=list, max_length=11)
    input: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_input_payload(self):
        if "dependency_results" in self.input:
            raise ValueError(
                "dependency_results is reserved for trusted orchestration handoff"
            )
        validate_json_payload(self.input, label=f"Plan step '{self.id}' input")
        return self


class ExecutionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    plan_id: str = Field(default_factory=lambda: str(uuid4()))
    goal: str = Field(min_length=3, max_length=300)
    authorized_scope: str = Field(min_length=3, max_length=500)
    authorization_confirmed: bool = False
    steps: list[PlanStep] = Field(min_length=1, max_length=12)

    @model_validator(mode="after")
    def validate_dependency_graph(self):
        step_ids = [step.id for step in self.steps]
        known_ids = set(step_ids)

        if len(step_ids) != len(known_ids):
            raise ValueError("step IDs must be unique")

        for step in self.steps:
            if len(step.depends_on) != len(set(step.depends_on)):
                raise ValueError(f"step '{step.id}' has duplicate dependencies")
            if step.id in step.depends_on:
                raise ValueError(f"step '{step.id}' cannot depend on itself")
            missing = set(step.depends_on) - known_ids
            if missing:
                raise ValueError(
                    f"step '{step.id}' references unknown dependencies: {sorted(missing)}"
                )

        dependencies = {step.id: set(step.depends_on) for step in self.steps}
        visited = set()
        active = set()

        def visit(step_id: str):
            if step_id in active:
                raise ValueError("dependency graph contains a cycle")
            if step_id in visited:
                return
            active.add(step_id)
            for dependency in dependencies[step_id]:
                visit(dependency)
            active.remove(step_id)
            visited.add(step_id)

        for step_id in step_ids:
            visit(step_id)

        return self


class PlanValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    valid: Literal[True] = True
    plan_id: str
    execution_order: list[str]
    step_count: int
    requires_human_approval: Literal[True] = True
    executable: Literal[False] = False


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    authorization_confirmed: Literal[True]
    approval_note: str = Field(min_length=10, max_length=500)


class PlanApprovalRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    approved_by: str
    approval_note: str
    approved_at: datetime


class StoredExecutionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    plan: ExecutionPlan
    status: Literal["pending_approval", "approved"]
    created_at: datetime
    approval: PlanApprovalRecord | None = None
    requires_human_approval: bool = True
    executable: Literal[False] = False
