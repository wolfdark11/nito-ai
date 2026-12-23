import json

import pytest

from app.ai.config import ProviderConfig
from app.ai.privacy import redact_sensitive_text
from app.ai.providers import ProviderResult
from app.ai.router import AIProviderGateway
from app.ai.schemas import AIRequest, ChatMessage, TokenUsage


def test_redaction_handles_escaped_quotes_in_json_secret_values():
    secret = 'prefix \\"quoted\\" suffix'
    payload = json.dumps({"secret": secret})

    redacted = redact_sensitive_text(payload)

    assert secret not in redacted
    assert "prefix" not in redacted
    assert "suffix" not in redacted
    assert "[REDACTED]" in redacted


@pytest.mark.anyio
async def test_cloud_requests_are_redacted_before_provider_transport(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    captured = {}

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            captured["content"] = request.messages[0].content
            return ProviderResult("ok", TokenUsage(input_tokens=10, output_tokens=5, total_tokens=15))

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    config = ProviderConfig(
        name="openai", kind="openai", base_url="https://provider.example/v1",
        model="test-model", api_key="test-key", enabled=True,
    )
    gateway = AIProviderGateway({"openai": config})
    request = AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content=(
            "Review api_key=private-value, secret=secret-value, "
            "NITO_APPROVAL_KEY=operator-secret, client_secret=client-value, "
            'password=pass-value and Bearer abc.def.token; "secret": "quoted value with spaces", '
            "client_secret='another spaced value'"
        ))],
        allow_cloud=True,
    )

    await gateway.generate(request)

    assert "private-value" not in captured["content"]
    assert "abc.def.token" not in captured["content"]
    for secret in ("secret-value", "operator-secret", "client-value", "pass-value", "quoted value with spaces", "another spaced value"):
        assert secret not in captured["content"]


@pytest.mark.anyio
async def test_usage_tracker_estimates_cost_only_with_configured_rates(monkeypatch):
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_INPUT_PER_MILLION", "2")
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_OUTPUT_PER_MILLION", "4")
    config = ProviderConfig(
        name="openai", kind="openai", base_url="https://provider.example/v1",
        model="test-model", api_key="test-key", enabled=True,
    )

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            return ProviderResult("ok", TokenUsage(input_tokens=1000000, output_tokens=500000, total_tokens=1500000))

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    gateway = AIProviderGateway({"openai": config})

    response = await gateway.generate(AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="test")],
        allow_cloud=True,
    ))

    assert response.estimated_cost_usd == pytest.approx(4.0)
    assert gateway.usage.snapshot()["openai:test-model"]["requests"] == 1
))
