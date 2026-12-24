import re
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.agents.registry import Agent
from app.core.scope import normalize_domain
from app.models.task import Task


AGENT_ID = "nito-kali-evidence-import-001"
AGENT_NAME = "NITO Kali Offline Evidence Import"
AGENT_CAPABILITIES = ["offline_security_evidence_import", "static_audit_evidence_review"]
MAX_FINDINGS = 100
SECRET_PATTERNS = (
    re.compile(r'''(?i)(["']?(?:api[_-]?key|access[_-]?token|password|passwd|secret)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)'''),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"),
)


def _redact(value: str) -> str:
    value = SECRET_PATTERNS[0].sub(r"\1[REDACTED]", value)
    return SECRET_PATTERNS[1].sub("Bearer [REDACTED]", value)


class OfflineFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    title: str = Field(min_length=1, max_length=200)
    severity: Literal["critical", "high", "medium", "low", "info"]
    description: str = Field(default="", max_length=2000)
    evidence: str = Field(default="", max_length=2000)
    recommendation: str = Field(default="", max_length=1000)

    @field_validator("title", "description", "evidence", "recommendation")
    @classmethod
    def trim_text(cls, value: str) -> str:
        value = value.strip()
        return _redact(value)


class KaliEvidenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    target: str = Field(min_length=1, max_length=253)
    source: Literal["kali_offline_export"]
    source_tool: str = Field(min_length=1, max_length=80)
    collected_at: str = Field(min_length=1, max_length=64)
    findings: list[OfflineFinding] = Field(max_length=MAX_FINDINGS)

    @field_validator("target")
    @classmethod
    def validate_target_domain(cls, value: str) -> str:
        try:
            return normalize_domain(value)
        except ValueError as exc:
            raise ValueError("Target must be a fully qualified domain name") from exc

    @field_validator("target", "source_tool", "collected_at")
    @classmethod
    def validate_nonblank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Field must not be blank")
        return value


async def execute_kali_evidence_import(agent: Agent, task: Task) -> dict:
    """Validate a user-supplied offline report; never execute tools or contact targets."""
    parameters = task.input.get("parameters", task.input)
    try:
        evidence = KaliEvidenceInput.model_validate(parameters)
    except ValidationError as exc:
        raise ValueError("Kali evidence import requires a valid offline export") from exc

    findings = [item.model_dump() for item in evidence.findings]
    counts = Counter(item["severity"] for item in findings)
    return {
        "success": True,
        "summary": (
            f"Imported {len(findings)} offline security finding(s) from "
            f"{evidence.source_tool}"
        ),
        "output": {
            "audit_type": "kali_offline_evidence_import",
            "target": evidence.target,
            "source": evidence.source,
            "source_tool": evidence.source_tool,
            "collected_at": evidence.collected_at,
            "finding_count": len(findings),
            "severity_counts": {
                severity: counts.get(severity, 0)
                for severity in ("critical", "high", "medium", "low", "info")
            },
            "findings": findings,
            "evidence_trust": "operator_supplied_unverified",
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "execution_mode": "offline_evidence_validation",
            "network_activity": False,
            "shell_commands_executed": False,
            "uploaded_files_accessed": False,
        },
    }


def register_kali_evidence_import(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Validates bounded, operator-supplied offline security audit "
                    "exports from Kali; performs no command execution or network access."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_kali_evidence_import)
