from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class ExecutionEngineRuntime(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    is_running: bool
    queue_size: int
    worker_count: int
    max_workers: int


class DashboardSummary(BaseModel):
    """Aggregated, non-sensitive operational counts for the dashboard."""

    model_config = ConfigDict(extra="forbid", strict=True)

    generated_at: datetime
    agents: dict[str, int]
    tasks: dict[str, int]
    plans: dict[str, int]
    runs: dict[str, int]
    executions: dict[str, int]
    execution_engine: ExecutionEngineRuntime


class RecentActivityItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    activity_type: Literal["task", "orchestration_run"]
    activity_id: str
    label: str
    status: str
    created_at: datetime


class DashboardTaskItem(BaseModel):
    """Minimal task metadata for the read-only dashboard; never expose payloads."""

    model_config = ConfigDict(extra="forbid", strict=True)

    id: str
    title: str
    agent_id: str | None = None
    status: Literal[
        "pending", "queued", "running", "completed", "failed", "cancelled"
    ]
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    orchestration_managed: bool = False


class DashboardPlanStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str
    title: str
    action: str
    depends_on: list[str]


class DashboardPlanItem(BaseModel):
    """Plan overview without task inputs or other execution payloads."""

    model_config = ConfigDict(extra="forbid", strict=True)

    plan_id: str
    goal: str
    authorized_scope: str
    status: Literal["pending_approval", "approved"]
    created_at: datetime
    steps: list[DashboardPlanStep]
    requires_human_approval: bool
    latest_session_id: str | None = None
    executable: Literal[False] = False


class DashboardRunStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    step_id: str
    position: int
    task_id: str | None = None
    depends_on: list[str]
    status: Literal[
        "ready", "blocked", "running", "completed", "failed", "skipped"
    ]


class DashboardRunItem(BaseModel):
    """Run progress without persisted error details."""

    model_config = ConfigDict(extra="forbid", strict=True)

    run_id: str
    session_id: str
    status: Literal["ready", "running", "completed", "failed"]
    created_at: datetime
    updated_at: datetime
    steps: list[DashboardRunStep]
    ready_step_ids: list[str]


class AgentPerformanceItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    agent_id: str
    name: str
    status: str
    total_executions: int
    completed: int
    failed: int
    cancelled: int
    success_rate: float
    average_duration_seconds: float | None = None



class DashboardReportItem(BaseModel):
    """Bounded, redacted security report data for authenticated operators."""

    model_config = ConfigDict(extra="forbid", strict=True)

    task_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=150)
    created_at: datetime
    summary: str = Field(max_length=2000)
    target: str = Field(max_length=512)
    finding_count: int = Field(ge=0)
    severity_counts: dict[str, int] = Field(max_length=5)
    report_markdown: str = Field(max_length=40000)
    ai_synthesis_status: str = Field(max_length=64)
    truncated: bool = False
