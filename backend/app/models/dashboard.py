from datetime import datetime
from pydantic import BaseModel, ConfigDict


class DashboardSummary(BaseModel):
    """Aggregated, non-sensitive operational counts for the dashboard."""

    model_config = ConfigDict(extra="forbid", strict=True)

    generated_at: datetime
    agents: dict[str, int]
    tasks: dict[str, int]
    plans: dict[str, int]
    runs: dict[str, int]
    executions: dict[str, int]
