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
