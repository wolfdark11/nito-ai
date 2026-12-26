import json
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


MAX_EXECUTION_RESULT_BYTES = 256 * 1024
MAX_EXECUTION_ARTIFACTS = 50


class ExecutionArtifact(BaseModel):
    """A reference to an output produced by an executor."""

    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(min_length=1, max_length=80)
    location: str | None = Field(default=None, max_length=2048)
    media_type: str | None = Field(default=None, max_length=120)
    metadata: dict = Field(default_factory=dict)


class ExecutionResult(BaseModel):
    """Validated, bounded, extensible result contract for agent executors.

    Extra fields remain supported so existing executors can migrate gradually.
    The serialized-size limit prevents an executor from persisting unbounded
    result payloads into task and execution-history records.
    """

    model_config = ConfigDict(extra="allow", strict=True)

    success: bool = True
    summary: str | None = Field(default=None, max_length=2000)
    output: dict = Field(default_factory=dict)
    artifacts: list[ExecutionArtifact] = Field(
        default_factory=list,
        max_length=MAX_EXECUTION_ARTIFACTS,
    )
    metadata: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_serialized_size(self):
        try:
            serialized = json.dumps(
                self.model_dump(mode="json"),
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("Execution result must contain JSON-safe values") from exc

        if len(serialized) > MAX_EXECUTION_RESULT_BYTES:
            raise ValueError(
                f"Execution result cannot exceed {MAX_EXECUTION_RESULT_BYTES} bytes"
            )

        return self


class ExecutionHistoryRecord(BaseModel):
    """Read-only execution audit record exposed to authenticated operators."""

    model_config = ConfigDict(extra="forbid", strict=True)

    id: int
    task_id: str
    agent_id: str
    status: Literal["running", "completed", "failed", "cancelled"]
    started_at: datetime
    completed_at: datetime | None = None
    result: dict | None = None
    error: str | None = Field(default=None, max_length=2000)
