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


def test_redaction_covers_additional_secret_fields_and_provider_tokens():
    from app.ai.privacy import redact_sensitive_text

    value = (
        'authorization: Bearer header.secret.value '
        'authorization: Basic dXNlcjpwYXNzd29yZA== '
        'https://api-user:api-password@internal.example/path '
        'client_secret="oauth-secret" '
        'secret=generic-secret '
        'private_key=private-value '
        'AKIA1234567890ABCDEF '
        'AIza123456789abcdefghijklmnopqrstuvwxyz '
        'ghp_abcdefghijklmnopqrstuvwxyz1234567890 '
        'github_pat_abcdefghijklmnopqrstuvwxyz1234567890 '
        'xoxb-1234567890-abcdefghij '
        'glpat-abcdefghijklmnopqrstuvwxyz1234567890 '
        'npm_abcdefghijklmnopqrstuvwxyz1234567890 '
        'pypi-abcdefghijklmnopqrstuvwxyz1234567890 '
        'ya29.abcdefghijklmnopqrstuvwxyz1234567890 '
        'ASIA1234567890ABCDEF '
        '-----BEGIN RSA PRIVATE KEY-----\nFAKE-PRIVATE-KEY-MATERIAL\n-----END RSA PRIVATE KEY-----'
    )
    result = redact_sensitive_text(value)

    for secret in (
        "header.secret.value",
        "dXNlcjpwYXNzd29yZA==",
        "api-user:api-password",
        "oauth-secret",
        "generic-secret",
        "private-value",
        "AKIA1234567890ABCDEF",
        "AIza123456789abcdefghijklmnopqrstuvwxyz",
        "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
        "github_pat_abcdefghijklmnopqrstuvwxyz1234567890",
        "xoxb-1234567890-abcdefghij",
        "glpat-abcdefghijklmnopqrstuvwxyz1234567890",
        "npm_abcdefghijklmnopqrstuvwxyz1234567890",
        "pypi-abcdefghijklmnopqrstuvwxyz1234567890",
        "ya29.abcdefghijklmnopqrstuvwxyz1234567890",
        "ASIA1234567890ABCDEF",
        "FAKE-PRIVATE-KEY-MATERIAL",
    ):
        assert secret not in result


def test_redaction_preserves_non_secret_context():
    from app.ai.privacy import redact_sensitive_text

    value = 'The token count=120 and the service is healthy.'
    assert redact_sensitive_text(value) == value
