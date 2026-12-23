from collections import Counter

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.agents.registry import Agent
from app.core.scope import normalize_domain
from app.models.task import Task


AGENT_ID = "nito-configuration-audit-001"
AGENT_NAME = "NITO Configuration Audit"
AGENT_CAPABILITIES = ["configuration_audit", "security_configuration_review"]

RULE_SEVERITIES = {
    "debug_mode": "high",
    "default_credentials_enabled": "critical",
    "mfa_required": "high",
    "audit_logging_enabled": "medium",
    "public_admin_interface": "high",
    "encryption_at_rest": "high",
    "password_min_length": "high",
    "session_timeout_minutes": "medium",
    "tls_min_version": "high",
}


class ConfigurationAuditInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    target: str = Field(min_length=1, max_length=253)
    settings: dict[str, bool | int | str] = Field(max_length=100)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value):
        if not value.strip():
            raise ValueError("Target must not be blank")
        return normalize_domain(value)

    @field_validator("settings")
    @classmethod
    def validate_setting_names(cls, value):
        if any(not key.strip() or len(key) > 100 for key in value):
            raise ValueError("Setting names must be non-empty and at most 100 characters")
        return value


def _evaluate_setting(name: str, value) -> tuple[str, str, str] | None:
    boolean_settings = {
        "debug_mode",
        "default_credentials_enabled",
        "mfa_required",
        "audit_logging_enabled",
        "public_admin_interface",
        "encryption_at_rest",
    }
    if name in boolean_settings and not isinstance(value, bool):
        return (
            f"{name} has an invalid value type",
            f"Set {name} to an explicit boolean value.",
            "This check expects a boolean setting and cannot assess the supplied value safely.",
        )
    if name in {"password_min_length", "session_timeout_minutes"} and type(value) is not int:
        return (
            f"{name} has an invalid value type",
            f"Set {name} to an integer value.",
            "This check expects an integer setting and cannot assess the supplied value safely.",
        )
    if name == "tls_min_version" and not isinstance(value, str):
        return (
            "tls_min_version has an invalid value type",
            "Set the minimum TLS version to the string value 1.2 or 1.3.",
            "This check expects a string protocol version and cannot assess the supplied value safely.",
        )
    if name == "debug_mode" and value is True:
        return (
            "Debug mode is enabled",
            "Disable debug mode in the assessed environment.",
            "Debug features can expose internal details and should not be enabled in production.",
        )
    if name == "default_credentials_enabled" and value is True:
        return (
            "Default credentials are enabled",
            "Replace default credentials and disable vendor-provided defaults.",
            "Known default credentials can provide an avoidable path into the system.",
        )
    if name == "mfa_required" and value is False:
        return (
            "Multi-factor authentication is not required",
            "Require multi-factor authentication for interactive accounts.",
            "A password alone provides weaker protection for privileged access.",
        )
    if name == "audit_logging_enabled" and value is False:
        return (
            "Audit logging is disabled",
            "Enable and protect security-relevant audit logging.",
            "Without audit records, security events are harder to investigate.",
        )
    if name == "public_admin_interface" and value is True:
        return (
            "Administrative interface is publicly exposed",
            "Restrict administrative access to an approved management network or access gateway.",
            "Publicly reachable administration surfaces increase exposure.",
        )
    if name == "encryption_at_rest" and value is False:
        return (
            "Encryption at rest is disabled",
            "Enable encryption at rest for stored sensitive data.",
            "Stored data may be exposed if underlying storage is accessed without authorization.",
        )
    if name == "password_min_length" and type(value) is int and value < 12:
        return (
            "Minimum password length is below policy",
            "Set the minimum password length to at least 12 characters.",
            "Shorter minimum lengths reduce resistance to password guessing.",
        )
    if name == "session_timeout_minutes" and (
        type(value) is int and (value < 1 or value > 30)
    ):
        return (
            "Session timeout is outside the recommended range",
            "Configure an inactivity timeout between 1 and 30 minutes.",
            "Long-lived unattended sessions increase the window for misuse.",
        )
    if name == "tls_min_version" and value.replace(" ", "").casefold() not in {
        "1.2",
        "1.3",
        "tls1.2",
        "tls1.3",
        "tlsv1.2",
        "tlsv1.3",
    }:
        return (
            "Minimum TLS version is below the supported baseline",
            "Require TLS 1.2 or TLS 1.3.",
            "Older protocol versions should not be used for current deployments.",
        )
    return None


async def execute_configuration_audit(agent: Agent, task: Task) -> dict:
    """Audit an explicitly supplied configuration snapshot; perform no network access."""
    parameters = task.input.get("parameters", task.input)
    try:
        audit_input = ConfigurationAuditInput.model_validate(parameters)
    except ValidationError as exc:
        raise ValueError("Configuration audit requires a target and valid settings") from exc

    findings = []
    checked_settings = []
    for name in sorted(set(audit_input.settings).intersection(RULE_SEVERITIES)):
        checked_settings.append(name)
        finding = _evaluate_setting(name, audit_input.settings[name])
        if finding is None:
            continue
        title, recommendation, description = finding
        findings.append(
            {
                "title": title,
                "severity": RULE_SEVERITIES[name],
                "description": description,
                "evidence": f"{name}={audit_input.settings[name]}",
                "recommendation": recommendation,
                "setting": name,
            }
        )

    counts = Counter(item["severity"] for item in findings)
    return {
        "success": True,
        "summary": (
            f"Reviewed {len(checked_settings)} known setting(s); "
            f"identified {len(findings)} finding(s)"
        ),
        "output": {
            "audit_type": "configuration_snapshot",
            "target": audit_input.target,
            "checked_settings": checked_settings,
            "unassessed_settings": sorted(
                set(audit_input.settings) - set(RULE_SEVERITIES)
            ),
            "not_provided_settings": sorted(
                set(RULE_SEVERITIES) - set(audit_input.settings)
            ),
            "finding_count": len(findings),
            "severity_counts": {
                severity: counts.get(severity, 0)
                for severity in ("critical", "high", "medium", "low", "info")
            },
            "findings": findings,
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "audit_mode": "static_configuration_snapshot",
            "network_activity": False,
        },
    }


def register_configuration_audit(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Read-only static review of explicitly supplied configuration "
                    "settings. Performs no network or system inspection."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_configuration_audit)
