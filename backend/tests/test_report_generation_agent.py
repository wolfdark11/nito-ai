import pytest

from app.agents.registry import Agent
from app.agents.report_generation import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    execute_report_generation,
    register_report_generation,
)
from app.models.task import Task


@pytest.mark.anyio
async def test_report_generation_builds_deterministic_severity_summary():
    task = Task(
        title="Generate assessment report",
        input={
            "action": "report_generation",
            "parameters": {
                "target": "example.test",
                "findings": [
                    {
                        "title": "Missing content security policy",
                        "severity": "high",
                        "description": "The response does not include CSP.",
                        "recommendation": "Define a restrictive content security policy.",
                    },
                    {
                        "title": "Missing referrer policy",
                        "severity": "low",
                    },
                ],
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["success"] is True
    assert result["output"]["finding_count"] == 2
    assert result["output"]["severity_counts"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 1,
        "info": 0,
    }
    assert "# Security Assessment Report" in result["output"]["report_markdown"]
    assert "Missing content security policy" in result["output"]["report_markdown"]


@pytest.mark.anyio
async def test_report_generation_escapes_untrusted_markdown_structure():
    task = Task(
        title="Generate escaped report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [
                    {
                        "title": "Injected ](https://invalid.test) title",
                        "severity": "info",
                        "description": "line one\n## forged heading",
                    }
                ],
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )
    report = result["output"]["report_markdown"]

    assert "Injected \\]" in report
    assert "line one ## forged heading" in report
    assert "\n## forged heading" not in report


@pytest.mark.anyio
async def test_report_generation_rejects_unknown_severity():
    task = Task(
        title="Reject invalid report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [{"title": "Invalid severity", "severity": "urgent"}],
            },
        },
    )

    with pytest.raises(ValueError, match="valid findings"):
        await execute_report_generation(
            Agent(id=AGENT_ID, name="Report Generator"), task
        )


def test_report_generation_registration_is_repeatable():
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

    register_report_generation(registry, engine)
    register_report_generation(registry, engine)

    assert registry.agent.id == AGENT_ID
    assert registry.agent.capabilities == AGENT_CAPABILITIES
    assert engine.executors[AGENT_ID] is execute_report_generation
    assert registry.updates == []
