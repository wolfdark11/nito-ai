import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.ai.privacy import redact_sensitive_text
from app.core.payload_validation import validate_json_payload
from app.core.scope import normalize_domain


ObservationKind = Literal["page", "feature", "form", "dns_asset"]
HypothesisCategory = Literal[
    "authentication",
    "authorization",
    "input_validation",
    "file_handling",
    "business_logic",
    "api_security",
    "configuration",
    "information_disclosure",
]
HypothesisStatus = Literal[
    "discovered",
    "under_review",
    "needs_evidence",
    "verified",
    "rejected",
    "inconclusive",
]
EvidenceKind = Literal[
    "http_response",
    "configuration_snapshot",
    "source_review",
    "imported_finding",
    "operator_note",
]
EvidenceStance = Literal["supports", "contradicts", "context"]
EvidenceProvenance = Literal["observed", "operator_supplied", "inferred"]

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|"
    r"secret|client[_-]?secret|nito[_-]?approval[_-]?key|authorization)"
)


def _redact_value(value: Any) -> Any:
    """Redact common credential values, including structured JSON payloads."""
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY.fullmatch(key.strip()):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = _redact_value(item)
        return redacted
    return value


def _clean_text(value: str) -> str:
    return _redact_value(value.strip())


class ObservationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    kind: ObservationKind
    target: str = Field(min_length=1, max_length=253)
    summary: str = Field(min_length=3, max_length=500)
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target")
    @classmethod
    def normalize_target(cls, value: str) -> str:
        try:
            return normalize_domain(value)
        except ValueError as exc:
            raise ValueError(
                "Observation target must be a fully qualified domain name"
            ) from exc

    @field_validator("summary")
    @classmethod
    def clean_summary(cls, value: str) -> str:
        cleaned = _clean_text(value)
        if len(cleaned) < 3:
            raise ValueError("Observation summary must contain at least 3 characters")
        return cleaned

    @field_validator("data")
    @classmethod
    def clean_and_validate_data(cls, value: dict[str, Any]) -> dict[str, Any]:
        data = _redact_value(value)
        validate_json_payload(data, label="Observation data")
        return data


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    observation_id: str
    session_id: str
    kind: ObservationKind
    target: str
    summary: str
    data: dict[str, Any]
    recorded_by: str
    created_at: datetime


class HypothesisCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    category: HypothesisCategory
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    rationale: str = Field(min_length=5, max_length=2000)
    required_evidence: str = Field(default="", max_length=1000)
    confidence: int = Field(default=0, ge=0, le=100)

    @field_validator("title", "rationale")
    @classmethod
    def clean_required_text(cls, value: str) -> str:
        cleaned = _clean_text(value)
        if len(cleaned) < 3:
            raise ValueError("Text field must not be blank")
        return cleaned

    @field_validator("description", "required_evidence")
    @classmethod
    def clean_optional_text(cls, value: str) -> str:
        return _clean_text(value)


class HypothesisStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    status: HypothesisStatus


class EvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    observation_id: str | None = Field(default=None, min_length=1, max_length=128)
    kind: EvidenceKind
    stance: EvidenceStance
    provenance: EvidenceProvenance
    summary: str = Field(min_length=3, max_length=500)
    content: dict[str, Any] = Field(default_factory=dict)

    @field_validator("summary")
    @classmethod
    def clean_summary(cls, value: str) -> str:
        cleaned = _clean_text(value)
        if len(cleaned) < 3:
            raise ValueError("Evidence summary must contain at least 3 characters")
        return cleaned

    @field_validator("content")
    @classmethod
    def clean_and_validate_content(cls, value: dict[str, Any]) -> dict[str, Any]:
        content = _redact_value(value)
        validate_json_payload(content, label="Evidence content")
        return content


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    evidence_id: str
    session_id: str
    hypothesis_id: str
    observation_id: str | None
    kind: EvidenceKind
    stance: EvidenceStance
    provenance: EvidenceProvenance
    summary: str
    content: dict[str, Any]
    recorded_by: str
    created_at: datetime


VerificationVerdict = Literal["passed", "failed", "inconclusive"]


class VerificationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    verification_id: str
    session_id: str
    hypothesis_id: str
    verifier: str
    verdict: VerificationVerdict
    method: str
    checked_observation_ids: list[str] = Field(default_factory=list)
    evidence_digest: str
    summary: str
    created_at: datetime


class Hypothesis(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    hypothesis_id: str
    session_id: str
    category: HypothesisCategory
    title: str
    description: str
    rationale: str
    required_evidence: str
    confidence: int
    status: HypothesisStatus
    rule_id: str = ""
    origin: str = "operator"
    fingerprint: str | None = None
    created_by: str
    updated_by: str
    created_at: datetime
    updated_at: datetime


class HypothesisDetail(Hypothesis):
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    verifications: list[VerificationRecord] = Field(default_factory=list)
