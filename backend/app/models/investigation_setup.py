from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


InvestigationCapabilityStatus = Literal[
    "passive_only",
    "active_non_destructive",
    "planned",
]


class ScopePreflightRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    target: str = Field(min_length=1, max_length=2048)


class ScopePreflightResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    in_scope: bool
    normalized_domain: str | None = None
    reason: str
    policy_authority: Literal["server_configuration"] = "server_configuration"


class InvestigationStepTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str
    title: str
    action: str
    depends_on: list[str] = Field(default_factory=list)
    input_defaults: dict[str, Any] = Field(default_factory=dict)


class InvestigationTypeCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str
    title: str
    status: InvestigationCapabilityStatus
    summary: str
    triggers: list[str] = Field(default_factory=list)
    runnable: bool = False
    requires_active_testing: bool = False
    reason: str = ""
    plan_steps: list[InvestigationStepTemplate] = Field(default_factory=list)


class InvestigationOptionCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str
    title: str
    available: bool
    used_in_workflow: bool
    reason: str = ""


class AIProviderCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str
    kind: str
    model: str
    enabled: bool


class ActiveTestingModuleCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    module_id: str
    title: str


class InvestigationCapabilities(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    scope_configured: bool
    active_scope_domain_count: int
    dns_pinning_enabled: bool
    browser_automation_enabled: bool
    active_testing_enabled: bool
    active_testing_modules: list[ActiveTestingModuleCapability]
    ai_cloud_enabled: bool
    ai_reporting_enabled: bool
    ai_providers: list[AIProviderCapability]
    investigation_types: list[InvestigationTypeCapability]
    options: list[InvestigationOptionCapability]


class WebAuditImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    task_id: str = Field(min_length=1, max_length=128)


class WebAuditImportResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session_id: str
    task_id: str
    target: str
    created_observation_ids: list[str]
