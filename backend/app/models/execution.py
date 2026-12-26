from pydantic import BaseModel, ConfigDict, Field


class ExecutionArtifact(BaseModel):
    """A reference to an output produced by an executor."""

    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(min_length=1, max_length=80)
    location: str | None = None
    media_type: str | None = None
    metadata: dict = Field(default_factory=dict)


class ExecutionResult(BaseModel):
    """Validated, extensible result contract for agent executors.

    Extra fields remain supported so existing executors can migrate gradually.
    """

    model_config = ConfigDict(extra="allow", strict=True)

    success: bool = True
    summary: str | None = None
    output: dict = Field(default_factory=dict)
    artifacts: list[ExecutionArtifact] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
