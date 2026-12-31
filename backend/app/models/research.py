from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.investigation import Hypothesis


class SitePage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str
    title: str = ""
    forms: int = 0


class FeatureArea(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    area: str
    paths: list[str] = Field(default_factory=list)


class SiteMap(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    pages: list[SitePage] = Field(default_factory=list)
    explored_paths: list[str] = Field(default_factory=list)
    unexplored_paths: list[str] = Field(default_factory=list)
    form_actions: list[str] = Field(default_factory=list)
    feature_areas: list[FeatureArea] = Field(default_factory=list)


class HypothesisGenerationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    created: list[Hypothesis] = Field(default_factory=list)
    skipped_duplicates: int = 0


class DebateCritique(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    specialist: str
    stance: Literal["context", "contradicts"]
    summary: str
    evidence_id: str


class DebateResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    hypothesis_id: str
    status: str
    critiques: list[DebateCritique] = Field(default_factory=list)
    disagreements: list[str] = Field(default_factory=list)


class VerificationFlag(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    code: str
    severity: Literal["info", "warning", "critical"]
    message: str


class EvidenceCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    evidence_id: str
    kind: str
    stance: str
    provenance: str
    summary: str
    observation_id: str | None = None
    observation_state: Literal[
        "linked",
        "verified_recheck",
        "unlinked",
        "missing",
        "session_mismatch",
    ]
    classification: Literal[
        "observation",
        "unlinked_observation_claim",
        "inference",
        "operator_claim",
    ]
    blocking_contradiction: bool = False


class VerificationSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    hypothesis_id: str
    session_id: str
    status: str
    can_verify: bool
    evidence_count: int
    provenance_counts: dict[str, int] = Field(default_factory=dict)
    stance_counts: dict[str, int] = Field(default_factory=dict)
    observations: list[str] = Field(default_factory=list)
    linked_observations: list[str] = Field(default_factory=list)
    unlinked_observations: list[str] = Field(default_factory=list)
    operator_claims: list[str] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    substantiated_contradictions: list[str] = Field(default_factory=list)
    inferred_contradictions: list[str] = Field(default_factory=list)
    verified_findings: list[str] = Field(default_factory=list)
    evidence_checks: list[EvidenceCheck] = Field(default_factory=list)
    flags: list[VerificationFlag] = Field(default_factory=list)


LoopAction = Literal[
    "observe",
    "hypothesize",
    "debate",
    "verify",
    "observe_next",
    "decide",
]


class LoopPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    stage: LoopAction
    remaining_actions: list[str] = Field(default_factory=list)
    unexplored_paths: list[str] = Field(default_factory=list)


class LoopStepResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    action: LoopAction
    outcome: Literal["action_taken", "blocked", "completed"]
    detail: str
    hypothesis_id: str | None = None
    target_url: str | None = None
    created_hypothesis_ids: list[str] = Field(default_factory=list)
    critique_evidence_ids: list[str] = Field(default_factory=list)
    verification: VerificationSummary | None = None


class KaliBridgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    task_id: str = Field(min_length=1, max_length=128)


class KaliBridgeResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    task_id: str
    target: str
    created: list[Hypothesis] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    skipped_duplicates: int = 0
