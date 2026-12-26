from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class PreparedSessionStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    step_id: str
    title: str
    action: str
    depends_on: list[str]
    status: Literal["ready", "blocked"]


class PreparedPlanSession(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    plan_id: str
    status: Literal["prepared"]
    created_at: datetime
    steps: list[PreparedSessionStep]
    ready_step_ids: list[str]
    execution_started: Literal[False] = False
