import pytest

from app.core.task_input_validation import validate_agent_task_input


@pytest.mark.parametrize(
    "agent_id",
    [
        "nito-asset-inventory-001",
        "nito-configuration-audit-001",
        "nito-report-generation-001",
        "nito-web-application-audit-001",
        "nito-web-security-headers-001",
    ],
)
def test_known_agents_reject_missing_target(agent_id):
    with pytest.raises(ValueError, match="requires a non-empty target"):
        validate_agent_task_input(agent_id, {})


def test_configuration_audit_requires_settings_object():
    with pytest.raises(ValueError, match="Configuration Audit input is invalid"):
        validate_agent_task_input(
            "nito-configuration-audit-001",
            {"target": "production-config"},
        )


def test_configuration_audit_accepts_valid_snapshot():
    validate_agent_task_input(
        "nito-configuration-audit-001",
        {
            "target": "production-config",
            "settings": {
                "debug_mode": False,
                "mfa_required": True,
                "tls_min_version": "1.3",
            },
        },
    )


def test_report_generation_requires_findings_array():
    with pytest.raises(ValueError, match="Report Generation input is invalid"):
        validate_agent_task_input(
            "nito-report-generation-001",
            {"target": "example.com"},
        )


def test_report_generation_accepts_empty_findings_list():
    validate_agent_task_input(
        "nito-report-generation-001",
        {"target": "example.com", "findings": []},
    )


def test_asset_inventory_rejects_non_domain_target():
    with pytest.raises(ValueError, match="fully-qualified domain"):
        validate_agent_task_input(
            "nito-asset-inventory-001",
            {"target": "localhost"},
        )


def test_wrapped_parameters_are_validated():
    with pytest.raises(ValueError, match="Web Security Headers requires"):
        validate_agent_task_input(
            "nito-web-security-headers-001",
            {"parameters": {}},
        )


def test_unassigned_task_input_is_not_agent_validated():
    validate_agent_task_input(None, {})
