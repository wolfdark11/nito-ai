
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


TaskStatus = Literal[
    "pending",
    "queued",
    "running",
    "completed",
    "failed",
    "cancelled"
]


class TaskCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=150)
    description: str = ""
    agent_id: str | None = None
    input: dict = Field(default_factory=dict)


class TaskStatusUpdate(BaseModel):
    status: TaskStatus


class Task(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))

    title: str
    description: str = ""
    agent_id: str | None = None

    status: TaskStatus = "pending"

    input: dict = Field(default_factory=dict)
    result: dict | None = None
    error: str | None = None

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    started_at: datetime | None = None
    completed_at: datetime | None = None
