import pytest

from app.ai.config import ProviderConfig
from app.ai.providers import ProviderResult
from app.ai.router import AIProviderGateway
from app.ai.schemas import AIRequest, ChatMessage, TokenUsage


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
        messages=[ChatMessage(role="user", content="Review this api_key=private-value and Bearer abc.def.token")],
        allow_cloud=True,
    )

    await gateway.generate(request)

    assert "private-value" not in captured["content"]
    assert "abc.def.token" not in captured["content"]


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



@pytest.mark.parametrize("rate", ["nan", "inf", "-inf", "-1"])
def test_usage_tracker_ignores_non_finite_or_negative_price_rates(monkeypatch, rate):
    from app.ai.usage import UsageTracker

    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_INPUT_PER_MILLION", rate)
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_OUTPUT_PER_MILLION", "1")
    tracker = UsageTracker()

    estimated = tracker.record(
        "openai",
        "test-model",
        TokenUsage(input_tokens=10, output_tokens=5, total_tokens=15),
    )

    assert estimated is None
    assert tracker.snapshot()["openai:test-model"]["requests"] == 1
    assert tracker.snapshot()["openai:test-model"]["estimated_cost_usd"] == 0.0
