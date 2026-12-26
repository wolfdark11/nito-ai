import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.agents.registry import Agent
from app.ai.providers import ProviderError
from app.agents import report_generation as report_agent
from app.agents.report_generation import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    execute_report_generation,
    register_report_generation,
)
from app.models.task import Task, TaskCreate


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



@pytest.mark.anyio
async def test_report_action_is_routable_to_registered_agent():
    from app.services.orchestrator import AgentOrchestrator
    from app.models.task import TaskCreate

    class FakeRegistry:
        def __init__(self, agent):
            self.agent = agent

        def list_all(self):
            return [self.agent]

    class FakeExecutors:
        def get(self, agent_id):
            return execute_report_generation if agent_id == AGENT_ID else None

    class FakeTasks:
        def __init__(self):
            self.created = None

        def create_task(self, data):
            self.created = Task(**data.model_dump())
            return self.created

        def list_all_tasks(self, status=None):
            if self.created is None or (
                status is not None and self.created.status != status
            ):
                return []
            return [self.created]

        def update_status(self, task_id, status, **kwargs):
            self.created = self.created.model_copy(
                update={"status": status, **kwargs}
            )
            return self.created

        def get_task(self, task_id):
            return self.created

        def delete_task(self, task_id):
            self.created = None
            return True

    class FakeEngine:
        def __init__(self):
            self.enqueued = []

        async def enqueue_task(self, task_id):
            self.enqueued.append(task_id)

    agent = Agent(
        id=AGENT_ID,
        name="Report Generator",
        capabilities=AGENT_CAPABILITIES,
    )
    tasks = FakeTasks()
    engine = FakeEngine()
    orchestrator = AgentOrchestrator(
        agent_registry=FakeRegistry(agent),
        executors=FakeExecutors(),
        tasks=tasks,
        engine=engine,
    )

    dispatched = await orchestrator.dispatch(
        TaskCreate(
            title="Generate a security report",
            input={
                "action": "report_generation",
                "parameters": {
                    "target": "example.test",
                    "findings": [],
                },
            },
        )
    )

    assert dispatched.agent_id == AGENT_ID
    assert dispatched.status == "queued"
    assert engine.enqueued == [dispatched.id]



@pytest.mark.anyio
async def test_report_includes_completed_dependency_outputs():
    task = Task(
        title="Generate report from orchestration results",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [],
            },
            "dependency_results": {
                "inventory": {
                    "task_id": "inventory-task",
                    "agent_id": "inventory-agent",
                    "result": {
                        "success": True,
                        "summary": "Inventory completed",
                        "output": {"asset_count": 3},
                    },
                }
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )
    report = result["output"]["report_markdown"]

    assert "## Dependency Results" in report
    assert "Inventory completed" in report
    assert '"asset_count": 3' in report



@pytest.mark.anyio
async def test_report_agent_normalizes_missing_security_headers():
    task = Task(
        title="Report missing HTTPS headers",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [],
            },
            "dependency_results": {
                "headers": {
                    "task_id": "headers-task",
                    "agent_id": "headers-agent",
                    "result": {
                        "success": True,
                        "summary": "Retrieved HTTPS security headers",
                        "output": {
                            "missing_security_headers": [
                                "content-security-policy"
                            ]
                        },
                    },
                }
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["output"]["finding_count"] == 1
    assert "Missing security header: content-security-policy" in (
        result["output"]["report_markdown"]
    )



def test_task_create_reserves_dependency_results_for_orchestration():
    with pytest.raises(ValueError, match="reserved for trusted orchestration"):
        TaskCreate(
            title="Reject caller-supplied dependency context",
            input={"dependency_results": {}},
        )

    with pytest.raises(ValueError, match="cannot be supplied in task parameters"):
        TaskCreate(
            title="Reject nested dependency context",
            input={"parameters": {"dependency_results": {}}},
        )


@pytest.mark.anyio
async def test_existing_task_dispatch_preserves_trusted_dependency_results():
    from app.services.orchestrator import AgentOrchestrator

    dependency_results = {
        "configuration": {
            "task_id": "configuration-task",
            "agent_id": "configuration-agent",
            "result": {
                "success": True,
                "summary": "Configuration reviewed",
                "output": {"findings": []},
            },
        }
    }

    class FakeRegistry:
        def __init__(self, agent):
            self.agent = agent

        def list_all(self):
            return [self.agent]

    class FakeExecutors:
        def get(self, agent_id):
            return execute_report_generation if agent_id == AGENT_ID else None

    class FakeTasks:
        def __init__(self):
            self.task = Task(
                id="report-task",
                title="Generate report",
                input={
                    "action": "report_generation",
                    "parameters": {
                        "target": "example.test",
                        "findings": [],
                    },
                    "dependency_results": dependency_results,
                },
            )

        def get_task(self, task_id):
            return self.task if task_id == self.task.id else None

        def list_all_tasks(self, status=None):
            if status is not None and self.task.status != status:
                return []
            return [self.task]

        def assign_agent(self, task_id, agent_id):
            self.task = self.task.model_copy(update={"agent_id": agent_id})
            return self.task

        def update_status(self, task_id, status):
            self.task = self.task.model_copy(update={"status": status})
            return self.task

    class FakeEngine:
        def __init__(self):
            self.enqueued = []

        async def enqueue_task(self, task_id):
            self.enqueued.append(task_id)

    agent = Agent(
        id=AGENT_ID,
        name="Report Generator",
        capabilities=AGENT_CAPABILITIES,
    )
    tasks = FakeTasks()
    engine = FakeEngine()
    orchestrator = AgentOrchestrator(
        agent_registry=FakeRegistry(agent),
        executors=FakeExecutors(),
        tasks=tasks,
        engine=engine,
    )

    dispatched = await orchestrator.dispatch_existing_task("report-task")

    assert dispatched.status == "queued"
    assert dispatched.agent_id == AGENT_ID
    assert dispatched.input["dependency_results"] == dependency_results
    assert engine.enqueued == ["report-task"]



@pytest.mark.anyio
async def test_report_generation_rejects_blank_target():
    task = Task(
        title="Reject blank report target",
        input={
            "parameters": {
                "target": "   ",
                "findings": [],
            },
        },
    )

    with pytest.raises(ValueError, match="valid findings"):
        await execute_report_generation(
            Agent(id=AGENT_ID, name="Report Generator"), task
        )



@pytest.mark.anyio
async def test_report_generation_rejects_dependency_results_for_another_target():
    task = Task(
        title="Reject mixed-target report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [],
            },
            "dependency_results": {
                "configuration": {
                    "task_id": "configuration-task",
                    "agent_id": "configuration-agent",
                    "result": {
                        "success": True,
                        "summary": "Configuration reviewed",
                        "output": {
                            "target": "other.example.test",
                            "findings": [],
                        },
                    },
                }
            },
        },
    )

    with pytest.raises(ValueError, match="does not match the report target"):
        await execute_report_generation(
            Agent(id=AGENT_ID, name="Report Generator"), task
        )



@pytest.mark.anyio
async def test_ai_report_synthesis_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("NITO_AI_REPORTING_ENABLED", raising=False)

    async def unexpected_provider_call(request):
        raise AssertionError("AI provider must not be called when reporting is disabled")

    monkeypatch.setattr(report_agent.gateway, "generate", unexpected_provider_call)
    task = Task(
        title="Generate deterministic report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [
                    {"title": "Missing HSTS", "severity": "medium"},
                ],
                "ai_assist": True,
            }
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["output"]["ai_synthesis_status"] == "disabled_by_server"
    assert "AI-Assisted Synthesis" not in result["output"]["report_markdown"]
    assert result["metadata"]["generation_mode"] == "deterministic"


@pytest.mark.anyio
async def test_ai_report_synthesis_uses_minimized_input_and_validated_priority_order(
    monkeypatch,
):
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "true")
    captured = {}

    async def fake_generate(request):
        captured["request"] = request
        return SimpleNamespace(
            content=json.dumps(
                {
                    "executive_summary": (
                        "The supplied findings identify two response security "
                        "controls that require operator review."
                    ),
                    "priority_order": [2, 1],
                }
            ),
            provider="ollama",
            model="local-test-model",
        )

    monkeypatch.setattr(report_agent.gateway, "generate", fake_generate)
    task = Task(
        title="Generate AI-assisted report",
        input={
            "parameters": {
                "target": "private-target.example",
                "findings": [
                    {
                        "title": "Weak CSP",
                        "severity": "high",
                        "description": (
                            "The policy permits unsafe-inline; api_key=private-secret-value; "
                            'password="' + ("long-private-secret-" * 30) + '"'
                        ),
                        "evidence": "API_KEY=private-secret-value",
                        "recommendation": "Remove unsafe-inline.",
                    },
                    {
                        "title": "Missing HSTS",
                        "severity": "medium",
                        "description": "The response omits HSTS.",
                        "evidence": "Private response evidence.",
                        "recommendation": "Enable HSTS.",
                    },
                ],
                "ai_assist": True,
            }
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    request = captured["request"]
    user_content = request.messages[1].content
    report = result["output"]["report_markdown"]

    assert request.task_type == "reporting"
    assert request.allow_cloud is False
    assert "private-target.example" not in user_content
    assert "private-secret-value" not in user_content
    assert "long-private-secret-" not in user_content
    assert "[REDACTED]" in user_content
    assert "Private response evidence" not in user_content
    assert "Weak CSP" in user_content
    assert "AI-Assisted Synthesis" in report
    assert report.index("Finding 2: Missing HSTS") < report.index(
        "Finding 1: Weak CSP"
    )
    assert result["output"]["ai_synthesis_status"] == "generated"
    assert result["metadata"]["ai_synthesis"]["provider"] == "ollama"
    assert "**Severity:** HIGH" in report
    assert "**Severity:** MEDIUM" in report


@pytest.mark.anyio
async def test_ai_report_synthesis_forwards_explicit_cloud_consent(monkeypatch):
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "true")
    captured = {}

    async def fake_generate(request):
        captured["allow_cloud"] = request.allow_cloud
        return SimpleNamespace(
            content=json.dumps(
                {
                    "executive_summary": (
                        "The supplied finding should be reviewed by the operator."
                    ),
                    "priority_order": [1],
                }
            ),
            provider="openai",
            model="test-model",
        )

    monkeypatch.setattr(report_agent.gateway, "generate", fake_generate)
    task = Task(
        title="Generate cloud-consented report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [{"title": "Missing HSTS", "severity": "medium"}],
                "ai_assist": True,
                "allow_cloud": True,
            }
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert captured["allow_cloud"] is True
    assert result["output"]["ai_synthesis_status"] == "generated"


@pytest.mark.anyio
async def test_invalid_ai_synthesis_falls_back_to_deterministic_report(monkeypatch):
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "true")

    async def fake_generate(request):
        return SimpleNamespace(
            content=json.dumps(
                {
                    "executive_summary": (
                        "The supplied finding requires operator review."
                    ),
                    "priority_order": [999],
                }
            ),
            provider="ollama",
            model="local-test-model",
        )

    monkeypatch.setattr(report_agent.gateway, "generate", fake_generate)
    task = Task(
        title="Generate fallback report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [{"title": "Missing HSTS", "severity": "medium"}],
                "ai_assist": True,
            }
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["success"] is True
    assert result["output"]["finding_count"] == 1
    assert result["output"]["ai_synthesis_status"] == "unavailable"
    assert "AI-Assisted Synthesis" not in result["output"]["report_markdown"]


def test_cloud_consent_requires_ai_assisted_reporting():
    with pytest.raises(ValueError, match="Cloud consent requires"):
        report_agent.ReportInput.model_validate(
            {
                "target": "example.test",
                "findings": [],
                "allow_cloud": True,
            }
        )



@pytest.mark.anyio
async def test_ai_report_prompt_is_bounded_to_thirty_findings(monkeypatch):
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "true")
    captured = {}

    async def fake_generate(request):
        captured["request"] = request
        return SimpleNamespace(
            content=json.dumps(
                {
                    "executive_summary": (
                        "The findings require prioritized operator review."
                    ),
                    "priority_order": [30],
                }
            ),
            provider="ollama",
            model="local-test-model",
        )

    monkeypatch.setattr(report_agent.gateway, "generate", fake_generate)
    findings = [
        {
            "title": f"Finding number {index}",
            "severity": "low",
            "description": "d" * 600,
            "recommendation": "r" * 600,
        }
        for index in range(31)
    ]
    task = Task(
        title="Generate bounded AI report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": findings,
                "ai_assist": True,
            }
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    user_content = captured["request"].messages[1].content
    prompt_data = json.loads(user_content)
    assert len(prompt_data["findings"]) == 30
    assert len(user_content) < 50000
    assert result["output"]["ai_synthesis_status"] == "generated_with_truncation"
    assert "only the first 30 findings" in result["output"]["report_markdown"]



@pytest.mark.anyio
async def test_ai_provider_failure_keeps_deterministic_report(monkeypatch):
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "true")

    async def failed_generate(request):
        raise ProviderError("provider unavailable")

    monkeypatch.setattr(report_agent.gateway, "generate", failed_generate)
    task = Task(
        title="Generate report when AI is offline",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [{"title": "Missing HSTS", "severity": "medium"}],
                "ai_assist": True,
            }
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["success"] is True
    assert result["output"]["finding_count"] == 1
    assert result["output"]["ai_synthesis_status"] == "unavailable"
    assert "Missing HSTS" in result["output"]["report_markdown"]



@pytest.mark.anyio
async def test_report_deduplicates_identical_findings_across_sources():
    missing_header = {
        "title": "Missing security header: x-frame-options",
        "severity": "medium",
        "description": "The HTTPS response did not include the x-frame-options header.",
        "evidence": "missing_security_headers contains x-frame-options",
        "recommendation": "Review and configure the x-frame-options response header.",
    }
    dependency = {
        "task_id": "headers-task",
        "agent_id": "headers-agent",
        "result": {
            "success": True,
            "summary": "Header review completed",
            "output": {
                "target": "example.test",
                "missing_security_headers": ["x-frame-options"],
            },
        },
    }
    task = Task(
        title="Deduplicate report findings",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [missing_header],
            },
            "dependency_results": {
                "headers-a": dependency,
                "headers-b": {
                    **dependency,
                    "task_id": "headers-task-b",
                },
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )
    report = result["output"]["report_markdown"]

    assert result["output"]["finding_count"] == 1
    assert result["output"]["duplicate_findings_omitted"] == 2
    assert report.count("### 1. Missing security header: x-frame-options") == 1



def test_report_target_rejects_embedded_credentials_and_query_parameters():
    for target in (
        "https://operator:private-password@example.test",
        "https://example.test/?token=private-token",
    ):
        with pytest.raises(ValidationError):
            report_agent.ReportInput.model_validate(
                {"target": target, "findings": []}
            )


def test_report_target_normalization_handles_origins_and_idna_domains():
    assert report_agent._normalized_target(
        "https://bücher.example/"
    ) == "xn--bcher-kva.example"
    assert report_agent._normalized_target(
        "XN--BCHER-KVA.EXAMPLE."
    ) == "xn--bcher-kva.example"


def test_report_target_rejects_non_https_urls_ports_and_paths():
    for target in (
        "http://example.test",
        "ftp://example.test",
        "https://example.test:8443",
        "https://example.test:",
        "https://example.test/admin",
    ):
        with pytest.raises(ValidationError):
            report_agent.ReportInput.model_validate(
                {"target": target, "findings": []}
            )


def test_report_target_accepts_https_origin_with_standard_port():
    assert report_agent._normalized_target("https://example.test:443/") == "example.test"
    assert report_agent._normalized_target("example.test") == "example.test"


def test_report_target_rejects_malformed_and_ip_literal_hosts():
    for target in (
        "example..test",
        "example.test..",
        "999.999.999.999",
        "127.1",
        "[::1]",
        "https://example.test?",
        "https://example.test#",
        "example.test:443",
    ):
        with pytest.raises(ValidationError):
            report_agent.ReportInput.model_validate(
                {"target": target, "findings": []}
            )

