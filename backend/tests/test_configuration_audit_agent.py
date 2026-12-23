import pytest

from app.agents.configuration_audit import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    execute_configuration_audit,
    register_configuration_audit,
)
from app.agents.registry import Agent
from app.models.task import Task


@pytest.mark.anyio
async def test_configuration_audit_reports_known_insecure_settings():
    task = Task(
        title="Review application configuration",
        input={
            "parameters": {
                "target": "staging.example.test",
                "settings": {
                    "debug_mode": True,
                    "default_credentials_enabled": True,
                    "mfa_required": False,
                    "audit_logging_enabled": True,
                    "password_min_length": 8,
                    "tls_min_version": "1.0",
                    "custom_setting": "unassessed",
                },
            }
        },
    )

    result = await execute_configuration_audit(
        Agent(id=AGENT_ID, name="Configuration Auditor"), task
    )
    output = result["output"]

    assert result["success"] is True
    assert output["finding_count"] == 5
    assert output["severity_counts"]["critical"] == 1
    assert output["severity_counts"]["high"] == 4
    assert output["checked_settings"] == [
        "audit_logging_enabled",
        "debug_mode",
        "default_credentials_enabled",
        "mfa_required",
        "password_min_length",
        "tls_min_version",
    ]
    assert output["unassessed_settings"] == ["custom_setting"]
    assert output["not_provided_settings"] == [
        "encryption_at_rest",
        "public_admin_interface",
        "session_timeout_minutes",
    ]


@pytest.mark.anyio
async def test_configuration_audit_does_not_flag_secure_known_settings():
    task = Task(
        title="Review hardened configuration",
        input={
            "parameters": {
                "target": "staging.example.test",
                "settings": {
                    "debug_mode": False,
                    "default_credentials_enabled": False,
                    "mfa_required": True,
                    "audit_logging_enabled": True,
                    "public_admin_interface": False,
                    "encryption_at_rest": True,
                    "password_min_length": 16,
                    "session_timeout_minutes": 15,
                    "tls_min_version": "1.3",
                },
            }
        },
    )

    result = await execute_configuration_audit(
        Agent(id=AGENT_ID, name="Configuration Auditor"), task
    )

    assert result["output"]["finding_count"] == 0
    assert result["output"]["unassessed_settings"] == []
    assert result["output"]["not_provided_settings"] == []


@pytest.mark.anyio
async def test_configuration_audit_rejects_non_scalar_settings():
    task = Task(
        title="Reject malformed configuration",
        input={
            "parameters": {
                "target": "staging.example.test",
                "settings": {"debug_mode": ["true"]},
            }
        },
    )

    with pytest.raises(ValueError, match="valid settings"):
        await execute_configuration_audit(
            Agent(id=AGENT_ID, name="Configuration Auditor"), task
        )


def test_configuration_audit_registration_is_repeatable():
    class FakeRegistry:
        def __init__(self):
            self.agent = None
            self.updates = []

        def get(self, agent_id):
            assert agent_id == AGENT_ID
            return self.agent

        def register(self, agent):
            self.agent = agent

        def update_capabilities(self, agent_id, capabilities):
            self.updates.append((agent_id, capabilities))

    class FakeEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeEngine()
    register_configuration_audit(registry, engine)
    register_configuration_audit(registry, engine)

    assert registry.agent.capabilities == AGENT_CAPABILITIES
    assert engine.executors[AGENT_ID] is execute_configuration_audit
    assert registry.updates == []



@pytest.mark.anyio
async def test_configuration_audit_flags_scalar_values_with_wrong_types():
    task = Task(
        title="Review malformed scalar setting",
        input={
            "parameters": {
                "target": "staging.example.test",
                "settings": {"debug_mode": "true"},
            }
        },
    )

    result = await execute_configuration_audit(
        Agent(id=AGENT_ID, name="Configuration Auditor"), task
    )

    assert result["output"]["finding_count"] == 1
    assert "invalid value type" in result["output"]["findings"][0]["title"]



@pytest.mark.anyio
async def test_report_agent_aggregates_configuration_audit_findings():
    from app.agents.report_generation import execute_report_generation

    config_task = Task(
        title="Audit configuration",
        input={
            "parameters": {
                "target": "staging.example.test",
                "settings": {"debug_mode": True},
            }
        },
    )
    config_result = await execute_configuration_audit(
        Agent(id=AGENT_ID, name="Configuration Auditor"), config_task
    )
    report_task = Task(
        title="Summarize configuration findings",
        input={
            "parameters": {
                "target": "staging.example.test",
                "findings": [],
            },
            "dependency_results": {
                "configuration": {
                    "task_id": "configuration-task",
                    "agent_id": AGENT_ID,
                    "result": config_result,
                }
            },
        },
    )

    report = await execute_report_generation(
        Agent(id="nito-report-test", name="Report Generator"), report_task
    )

    assert report["output"]["finding_count"] == 1
    assert "Debug mode is enabled" in report["output"]["report_markdown"]



@pytest.mark.anyio
async def test_configuration_audit_rejects_blank_target():
    task = Task(
        title="Reject blank target",
        input={"parameters": {"target": "   ", "settings": {}}},
    )

    with pytest.raises(ValueError, match="valid settings"):
        await execute_configuration_audit(
            Agent(id=AGENT_ID, name="Configuration Auditor"), task
        )


@pytest.mark.anyio
async def test_configuration_audit_normalizes_and_rejects_invalid_target_domains():
    valid = Task(
        title="Normalize configuration target",
        input={
            "parameters": {
                "target": "BÜCHER.EXAMPLE.",
                "settings": {},
            }
        },
    )
    result = await execute_configuration_audit(
        Agent(id=AGENT_ID, name="Configuration Auditor"), valid
    )
    assert result["output"]["target"] == "xn--bcher-kva.example"

    for target in ("example..test", "127.1", "https://example.test", "   "):
        task = Task(
            title="Reject invalid configuration target",
            input={"parameters": {"target": target, "settings": {}}},
        )
        with pytest.raises(ValueError, match="valid settings"):
            await execute_configuration_audit(
                Agent(id=AGENT_ID, name="Configuration Auditor"), task
            )

