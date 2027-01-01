from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


ActiveTestStatus = Literal[
    "draft",
    "pending_approval",
    "approved",
    "running",
    "completed",
    "failed",
    "cancelled",
    "blocked",
]

ActiveTestCategory = Literal[
    "security_headers",
    "cors_misconfiguration",
    "information_disclosure",
    "open_redirect",
    "csrf_configuration",
    "cookie_security",
    "tls_configuration",
    "reflected_xss_indicator",
    "api_security_configuration",
    "authz_observation",
]

ALLOWED_METHODS = frozenset({"GET", "HEAD"})
ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"pending_approval", "cancelled"}),
    "pending_approval": frozenset({"approved", "cancelled", "blocked"}),
    "approved": frozenset({"running", "cancelled", "blocked"}),
    "running": frozenset({"completed", "failed", "cancelled", "blocked"}),
    "blocked": frozenset({"cancelled"}),
    "completed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
}

MAX_REQUEST_LIMIT = 3
MAX_TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 65536
OPEN_REDIRECT_CANARY = "https://example.invalid/nito-canary"
REFLECT_XSS_CANARY = "NITO_REFLECT_CANARY_7f3a9"
CANARY_PARAMETER_CATEGORIES = frozenset({"open_redirect", "reflected_xss_indicator"})
MAX_TITLE_LENGTH = 200
MAX_TEXT_LENGTH = 1000


class ActiveTestDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    hypothesis_id: str = Field(min_length=1, max_length=128)
    category: ActiveTestCategory
    title: str = Field(min_length=3, max_length=MAX_TITLE_LENGTH)
    purpose: str = Field(min_length=5, max_length=MAX_TEXT_LENGTH)
    expected_impact: str = Field(default="", max_length=MAX_TEXT_LENGTH)
    target_url: str = Field(min_length=8, max_length=2048)
    method: Literal["GET", "HEAD"] = "GET"
    parameter: str | None = Field(default=None, min_length=1, max_length=64)
    request_limit: int = Field(default=1, ge=1, le=MAX_REQUEST_LIMIT)
    timeout_seconds: float = Field(default=5.0, gt=0, le=MAX_TIMEOUT_SECONDS)
    max_response_bytes: int = Field(default=16384, ge=1024, le=MAX_RESPONSE_BYTES)

    @field_validator("title", "purpose", "expected_impact")
    @classmethod
    def clean_text(cls, value: str) -> str:
        return " ".join(value.split())

    @field_validator("target_url")
    @classmethod
    def clean_url(cls, value: str) -> str:
        return value.strip()

    @field_validator("parameter")
    @classmethod
    def clean_parameter(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or not cleaned.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Parameter name must contain only letters, digits, '_' or '-'")
        return cleaned

    def definition_payload(self) -> dict[str, Any]:
        return self.model_dump()


class ActiveTestCreate(ActiveTestDefinition):
    session_id: str = Field(min_length=1, max_length=128)


class ActiveTestUpdate(ActiveTestDefinition):
    pass


class ActiveTestApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    note: str = Field(default="", max_length=500)


class ActiveTestCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    reason: str = Field(default="cancelled by operator", max_length=500)


class ActiveTest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    test_id: str
    session_id: str
    hypothesis_id: str
    category: ActiveTestCategory
    title: str
    purpose: str
    expected_impact: str
    target_url: str
    method: str
    parameter: str | None = None
    request_limit: int
    timeout_seconds: float
    max_response_bytes: int
    status: ActiveTestStatus
    plan_digest: str
    definition_version: int
    parent_test_id: str | None = None
    created_by: str
    updated_by: str
    created_at: datetime
    updated_at: datetime
    approved_by: str | None = None
    approved_at: datetime | None = None
    approval_expires_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    cancelled_by: str | None = None
    cancelled_at: datetime | None = None
    stop_reason: str | None = None
    request_count: int = 0
    last_error: str | None = None

    def definition_payload(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "category": self.category,
            "title": self.title,
            "purpose": self.purpose,
            "expected_impact": self.expected_impact,
            "target_url": self.target_url,
            "method": self.method,
            "parameter": self.parameter,
            "request_limit": self.request_limit,
            "timeout_seconds": self.timeout_seconds,
            "max_response_bytes": self.max_response_bytes,
        }


class ActiveTestApproval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    approval_id: str
    test_id: str
    plan_digest: str
    principal: str
    decision: Literal["approved", "rejected"]
    note: str
    created_at: datetime


class ActiveTestRequestRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    request_id: str
    run_id: str
    test_id: str
    target_url: str
    method: str
    category: str
    status_code: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_sha256: str | None = None
    response_bytes: int = 0
    response_excerpt: str = ""
    observation_id: str | None = None
    detection_status: str = "not_evaluated"
    confidence: int = 0
    verification_status: str = "not_evaluated"
    module_details: dict[str, Any] = Field(default_factory=dict)
    outcome: str
    created_at: datetime


class ActiveTestRun(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    run_id: str
    test_id: str
    session_id: str
    hypothesis_id: str
    status: ActiveTestStatus
    started_at: datetime
    completed_at: datetime | None = None
    stop_reason: str | None = None
    request_count: int = 0
    created_by: str


class ActiveTestProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    test: ActiveTest
    restrictions: dict[str, Any]
    approval_required: bool = True
    approved: bool = False


class ActiveTestAdvisoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    allow_cloud: bool = False


class ActiveTestAdvisoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    test_id: str
    advisory_type: Literal["rationale", "result_interpretation"]
    advisory_only: Literal[True] = True
    status: Literal[
        "generated", "disabled_by_server", "unavailable", "skipped_no_results"
    ]
    advisory_text: str = ""
    provider: str | None = None
    model: str | None = None
    state_changed: Literal[False] = False
    redaction_applied: Literal[True] = True
    note: str = (
        "Advisory text only. It does not change test state, approval, or verification."
    )


class ActiveTestAudit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    audit_id: str
    test_id: str | None = None
    action: str
    principal: str
    decision: str
    detail: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
