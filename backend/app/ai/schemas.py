from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=50000)


class AIRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    task_type: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_-]*$")
    messages: list[ChatMessage] = Field(min_length=1, max_length=40)
    max_tokens: int = Field(default=2048, ge=1, le=8192)
    temperature: float = Field(default=0.2, ge=0, le=2)
    allow_cloud: bool = False

    @model_validator(mode="after")
    def validate_messages(self):
        if not any(message.role == "user" for message in self.messages):
            raise ValueError("At least one user message is required")
        if sum(len(message.content) for message in self.messages) > 100000:
            raise ValueError("Combined message content exceeds 100000 characters")
        return self


class TokenUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)


class AIResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    provider: str
    model: str
    content: str
    usage: TokenUsage = Field(default_factory=TokenUsage)
    estimated_cost_usd: float | None = None
    fallback_used: bool = False
