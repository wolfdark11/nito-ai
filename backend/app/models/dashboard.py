from datetime import datetime
from pydantic import BaseModel, ConfigDict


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

    activity_type: str
    activity_id: str
    label: str
    status: str
    created_at: datetime
