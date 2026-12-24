import pytest

from app.agents.kali_evidence_import import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    execute_kali_evidence_import,
    register_kali_evidence_import,
)
from app.agents.registry import Agent
from app.models.task import Task


def _task(parameters):
    return Task(
        title="Import offline Kali audit evidence",
        input={"parameters": parameters},
    )


@pytest.mark.anyio
async def test_kali_import_validates_offline_findings_and_redacts_secrets():
    task = _task(
        {
            "target": "kali.example.test",
            "source": "kali_offline_export",
            "source_tool": "local-audit-export",
            "collected_at": "2026-12-24T10:00:00Z",
            "findings": [
                {
                    "title": "Audit logging is disabled",
                    "severity": "high",
                    "description": "Configuration contains \"password\": \"hunter two words\"",
                    "evidence": "api_key=\"private value\"",
                    "recommendation": "Enable protected audit logging.",
                }
            ],
        }
    )

    result = await execute_kali_evidence_import(
        Agent(id=AGENT_ID, name="Kali Import"), task
    )

    finding = result["output"]["findings"][0]
    assert result["success"] is True
    assert result["output"]["finding_count"] == 1
    assert result["output"]["severity_counts"]["high"] == 1
    assert "[REDACTED]" in finding["description"]
    assert "hunter" not in finding["description"]
    assert "two words" not in finding["description"]
    assert "[REDACTED]" in finding["evidence"]
    assert "private value" not in finding["evidence"]
    assert result["output"]["evidence_trust"] == "operator_supplied_unverified"
    assert result["metadata"]["network_activity"] is False
    assert result["metadata"]["shell_commands_executed"] is False
    assert result["metadata"]["uploaded_files_accessed"] is False


@pytest.mark.anyio
async def test_kali_import_rejects_unknown_fields_and_non_offline_sources():
    base = {
        "target": "kali.example.test",
        "source": "kali_offline_export",
        "source_tool": "local-audit-export",
        "collected_at": "2026-12-24T10:00:00Z",
        "findings": [],
    }
    for parameters in (
        {**base, "command": "unexpected"},
        {**base, "source": "live_scan"},
        {**base, "allow_shell": True},
    ):
        with pytest.raises(ValueError, match="valid offline export"):
            await execute_kali_evidence_import(
                Agent(id=AGENT_ID, name="Kali Import"), _task(parameters)
            )


@pytest.mark.anyio
async def test_kali_import_bounds_findings_and_field_sizes():
    base = {
        "target": "kali.example.test",
        "source": "kali_offline_export",
        "source_tool": "local-audit-export",
        "collected_at": "2026-12-24T10:00:00Z",
        "findings": [
            {"title": f"Finding {index}", "severity": "info"}
            for index in range(101)
        ],
    }
    with pytest.raises(ValueError, match="valid offline export"):
        await execute_kali_evidence_import(
            Agent(id=AGENT_ID, name="Kali Import"), _task(base)
        )


def test_kali_import_registration_is_repeatable():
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
    register_kali_evidence_import(registry, engine)
    register_kali_evidence_import(registry, engine)

    assert registry.agent.capabilities == AGENT_CAPABILITIES
    assert engine.executors[AGENT_ID] is execute_kali_evidence_import
    assert registry.updates == []
