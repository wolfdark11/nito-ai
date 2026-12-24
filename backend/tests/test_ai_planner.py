import json

import pytest

from app.ai.planner import AIPlanner
from app.ai.schemas import AIResponse, TokenUsage


class FakeGateway:
    async def generate(self, request):
        assert request.task_type == "planning"
        return AIResponse(
            provider="ollama",
            model="test-model",
            content=json.dumps({
                "plan_id": "model-controlled-id",
                "goal": "Model changed the goal",
                "authorized_scope": "attacker-controlled-scope",
                "authorization_confirmed": True,
                "steps": [{
                    "id": "headers",
                    "title": "Review HTTPS security headers",
                    "action": "web_security_headers",
                    "agent_id": "unregistered-model-agent",
                    "input": {"target": "example.test"},
                }],
            }),
            usage=TokenUsage(total_tokens=10),
        )


@pytest.mark.anyio
async def test_planner_never_accepts_model_claimed_authorization():
    planner = AIPlanner(FakeGateway())

    plan = await planner.propose(
        goal="Review HTTPS security headers",
        authorized_scope="example.test only",
    )

    assert plan.plan_id != "model-controlled-id"
    assert plan.goal == "Review HTTPS security headers"
    assert plan.steps[0].agent_id is None
    assert plan.authorization_confirmed is False
    assert plan.authorized_scope == "example.test only"
    assert plan.steps[0].action == "web_security_headers"


class InvalidGateway:
    async def generate(self, request):
        return AIResponse(
            provider="ollama",
            model="test-model",
            content='{"goal": "not a valid plan"}',
        )


@pytest.mark.anyio
async def test_planner_rejects_invalid_provider_output():
    planner = AIPlanner(InvalidGateway())

    with pytest.raises(ValueError, match="valid NITO execution plan"):
        await planner.propose(
            goal="Review service",
            authorized_scope="example.test only",
        )



class ReportConsentGateway:
    async def generate(self, request):
        return AIResponse(
            provider="ollama",
            model="test-model",
            content=json.dumps({
                "steps": [{
                    "id": "report",
                    "title": "Generate assessment report",
                    "action": "report_generation",
                    "input": {
                        "target": "example.test",
                        "findings": [],
                        "ai_assist": True,
                        "allow_cloud": True,
                    },
                }],
            }),
            usage=TokenUsage(total_tokens=10),
        )


@pytest.mark.anyio
async def test_planner_cannot_grant_ai_report_or_cloud_consent():
    planner = AIPlanner(ReportConsentGateway())

    plan = await planner.propose(
        goal="Prepare a security report",
        authorized_scope="example.test only",
        allow_cloud=True,
    )

    assert plan.steps[0].action == "report_generation"
    assert plan.steps[0].input["ai_assist"] is False
    assert plan.steps[0].input["allow_cloud"] is False


class UnsupportedNetworkAuditGateway:
    async def generate(self, request):
        return AIResponse(
            provider="ollama",
            model="test-model",
            content=json.dumps({
                "steps": [{
                    "id": "network",
                    "title": "Network audit",
                    "action": "network_audit",
                }],
            }),
        )


@pytest.mark.anyio
async def test_planner_rejects_unsupported_network_audit_action():
    planner = AIPlanner(UnsupportedNetworkAuditGateway())

    with pytest.raises(ValueError, match="valid NITO execution plan"):
        await planner.propose(
            goal="Review an authorized environment",
            authorized_scope="example.test only",
        )
