from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


RunStepStatus = Literal[
    "ready",
    "blocked",
    "running",
    "completed",
    "failed",
    "skipped",
]


class OrchestrationRunStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    step_id: str
    position: int
    task_id: str | None = None
    depends_on: list[str]
    status: RunStepStatus
    error: str | None = Field(default=None, max_length=2000)


class OrchestrationRun(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    run_id: str
    session_id: str
    status: Literal["ready", "running", "completed", "failed"]
    created_at: datetime
    updated_at: datetime
    steps: list[OrchestrationRunStep]
    ready_step_ids: list[str]


class PlanExecutionProgress(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    action: Literal["dispatched", "waiting", "completed", "failed"]
    run: OrchestrationRun
    active_step_id: str | None = None
    task_id: str | None = None
