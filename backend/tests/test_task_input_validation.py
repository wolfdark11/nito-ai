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


def test_create_task_rejects_invalid_agent_input_before_persistence(monkeypatch):
    from fastapi import HTTPException

    from app.api import tasks as tasks_api
    from app.models.task import TaskCreate

    class NeverPersistTaskManager:
        def create_task(self, data):
            raise AssertionError("Invalid task must not be persisted")

    monkeypatch.setattr(tasks_api, "task_manager", NeverPersistTaskManager())
    payload = TaskCreate(
        title="Missing target task",
        agent_id="nito-web-security-headers-001",
        input={},
    )
    with pytest.raises(HTTPException) as error:
        tasks_api.create_task(payload)

    assert error.value.status_code == 400
    assert "requires a non-empty target" in error.value.detail


def test_retry_rejects_legacy_invalid_agent_input_before_persistence(monkeypatch):
    from fastapi import HTTPException

    from app.api import tasks as tasks_api
    from app.models.task import Task

    source = Task(
        id="legacy-invalid-task",
        title="Legacy invalid task",
        agent_id="nito-report-generation-001",
        status="failed",
        input={},
    )

    class NeverPersistTaskManager:
        def get_task(self, task_id):
            return source if task_id == source.id else None

        def is_orchestration_managed(self, task_id):
            return False

        def create_task(self, data):
            raise AssertionError("Invalid retry must not be persisted")

    monkeypatch.setattr(tasks_api, "task_manager", NeverPersistTaskManager())
    with pytest.raises(HTTPException) as error:
        tasks_api.retry_task(source.id)

    assert error.value.status_code == 400
    assert "requires a non-empty target" in error.value.detail
