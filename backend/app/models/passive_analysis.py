from pydantic import BaseModel, ConfigDict, Field


class PassiveCitation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    observation_id: str
    target: str
    location: str
    excerpt: str
    page_url: str | None = None


class PassiveHypothesisResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    hypothesis_id: str
    rule_id: str
    category: str
    title: str
    status: str
    verdict: str | None = None
    citations: list[PassiveCitation] = Field(default_factory=list)


class PassiveAnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    created: list[PassiveHypothesisResult] = Field(default_factory=list)
    skipped_duplicates: int = 0
    verified_count: int = 0
    rejected_count: int = 0
    needs_evidence_count: int = 0


class PassiveVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    verification_id: str | None = None
    hypothesis_id: str
    session_id: str
    rule_id: str
    status: str
    verdict: str
    summary: str
    method: str
    checked_observation_ids: list[str] = Field(default_factory=list)
    evidence_digest: str


class AssetInventoryBridgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    task_id: str = Field(min_length=1, max_length=128)


class AssetInventoryBridgeResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    task_id: str
    created_observation_ids: list[str] = Field(default_factory=list)
    host_count: int = 0
    skipped_hosts: int = 0
