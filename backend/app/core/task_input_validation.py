"""Server-side validation for operator-created agent task payloads."""

from typing import Any


def validate_agent_task_input(agent_id: str | None, task_input: dict[str, Any]) -> None:
    """Validate known agent input contracts before a task is persisted."""
    if agent_id is None:
        return

    parameters = task_input.get("parameters", task_input)
    if not isinstance(parameters, dict):
        raise ValueError("Task parameters must be an object")

    target = parameters.get("target")
    target_required = {
        "nito-asset-inventory-001": "Asset Inventory",
        "nito-shodan-recon-001": "Shodan Recon",
        "nito-web-application-audit-001": "Web Application Audit",
        "nito-web-security-headers-001": "Web Security Headers",
        "nito-configuration-audit-001": "Configuration Audit",
        "nito-report-generation-001": "Report Generation",
    }
    if agent_id not in target_required:
        return
    if not isinstance(target, str) or not target.strip():
        raise ValueError(f"{target_required[agent_id]} requires a non-empty target")

    try:
        if agent_id in {"nito-asset-inventory-001", "nito-shodan-recon-001"}:
            from app.core.scope import normalize_domain

            normalize_domain(target)
        elif agent_id == "nito-configuration-audit-001":
            from app.agents.configuration_audit import ConfigurationAuditInput

            if not parameters.get("settings"):
                raise ValueError("Configuration Audit requires at least one setting")
            ConfigurationAuditInput.model_validate(parameters)
        elif agent_id == "nito-report-generation-001":
            from app.agents.report_generation import ReportInput

            ReportInput.model_validate(parameters)
    except ValueError as exc:
        if isinstance(exc, ValueError) and str(exc).startswith(
            ("A valid", "Domain", "IP", "Non-canonical", "Numeric")
        ):
            raise
        raise ValueError(f"{target_required[agent_id]} input is invalid") from exc
    except Exception as exc:
        # Keep schema implementation details out of the public API response.
        raise ValueError(f"{target_required[agent_id]} input is invalid") from exc
