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


@pytest.mark.anyio
async def test_cloud_spend_budget_blocks_request_before_provider_call(monkeypatch):
    from app.ai.providers import ProviderError

    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    monkeypatch.setenv("NITO_AI_MAX_ESTIMATED_COST_USD", "0.00001")
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_INPUT_PER_MILLION", "2")
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_OUTPUT_PER_MILLION", "4")
    calls = []

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            calls.append(request)
            return ProviderResult("should not run", TokenUsage())

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    config = ProviderConfig(
        name="openai", kind="openai", base_url="https://provider.example/v1",
        model="test-model", api_key="test-key", enabled=True,
    )
    gateway = AIProviderGateway({"openai": config})
    request = AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="test")],
        max_tokens=10,
        allow_cloud=True,
    )

    with pytest.raises(ProviderError, match="budget would be exceeded"):
        await gateway.generate(request)

    assert calls == []


@pytest.mark.anyio
async def test_cloud_spend_budget_counts_prior_usage(monkeypatch):
    from app.ai.providers import ProviderError

    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    monkeypatch.setenv("NITO_AI_MAX_ESTIMATED_COST_USD", "0.00007")
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_INPUT_PER_MILLION", "2")
    monkeypatch.setenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_OUTPUT_PER_MILLION", "4")

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            return ProviderResult(
                "ok", TokenUsage(input_tokens=1000, output_tokens=1000, total_tokens=2000)
            )

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    config = ProviderConfig(
        name="openai", kind="openai", base_url="https://provider.example/v1",
        model="test-model", api_key="test-key", enabled=True,
    )
    gateway = AIProviderGateway({"openai": config})
    request = AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="test")],
        max_tokens=10,
        allow_cloud=True,
    )

    await gateway.generate(request)
    with pytest.raises(ProviderError, match="budget would be exceeded"):
        await gateway.generate(request)


@pytest.mark.anyio
async def test_cloud_spend_budget_requires_valid_prices(monkeypatch):
    from app.ai.providers import ProviderError

    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    monkeypatch.setenv("NITO_AI_MAX_ESTIMATED_COST_USD", "1")
    monkeypatch.delenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_INPUT_PER_MILLION", raising=False)
    monkeypatch.delenv("NITO_AI_PRICE_OPENAI_TEST_MODEL_OUTPUT_PER_MILLION", raising=False)
    config = ProviderConfig(
        name="openai", kind="openai", base_url="https://provider.example/v1",
        model="test-model", api_key="test-key", enabled=True,
    )
    gateway = AIProviderGateway({"openai": config})

    with pytest.raises(ProviderError, match="require valid input and output prices"):
        await gateway.generate(AIRequest(
            task_type="planning",
            messages=[ChatMessage(role="user", content="test")],
            max_tokens=10,
            allow_cloud=True,
        ))


def test_usage_tracker_cost_reservations_are_atomic():
    from app.ai.usage import UsageTracker

    tracker = UsageTracker()
    assert tracker.reserve_cost(0.6, 1.0) is True
    assert tracker.reserve_cost(0.5, 1.0) is False
    tracker.release_cost(0.6)
    assert tracker.reserve_cost(0.5, 1.0) is True


def test_usage_tracker_rejects_invalid_budget_values(monkeypatch):
    from app.ai.providers import ProviderError

    config = ProviderConfig(
        name="ollama", kind="ollama", base_url="http://127.0.0.1:11434",
        model="local-model", enabled=True,
    )
    gateway = AIProviderGateway({"ollama": config})
    for value in ("nan", "inf", "-1", "not-a-number"):
        monkeypatch.setenv("NITO_AI_MAX_ESTIMATED_COST_USD", value)
        with pytest.raises(ProviderError, match="NITO_AI_MAX_ESTIMATED_COST_USD"):
            gateway._configured_budget()
