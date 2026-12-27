import pytest

from app.ai.config import ProviderConfig, load_provider_configs
from app.ai.privacy import redact_sensitive_text
from app.ai.providers import ProviderError, ProviderResult
from app.ai.router import AIProviderGateway
from app.ai.schemas import AIRequest, ChatMessage, TokenUsage


def _config(name, kind="openai", model="test-model"):
    return ProviderConfig(
        name=name,
        kind=kind,
        base_url="https://provider.example/v1" if kind != "ollama" else "http://127.0.0.1:11434",
        model=model,
        api_key="test-secret" if kind != "ollama" else None,
        enabled=True,
    )


def _request(allow_cloud=False, max_tokens=100):
    return AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="Plan a defensive review")],
        max_tokens=max_tokens,
        allow_cloud=allow_cloud,
    )


def test_redaction_removes_common_credentials():
    value = 'api_key=sk-test-secret Bearer abc.def.ghi password:topsecret {"client_secret": "json-secret"}'
    result = redact_sensitive_text(value)

    assert "sk-test-secret" not in result
    assert "abc.def.ghi" not in result
    assert "topsecret" not in result
    assert "json-secret" not in result


def test_cloud_provider_can_be_enabled_by_key_when_route_supplies_model(monkeypatch):
    monkeypatch.setenv("NITO_AI_OPENAI_API_KEY", "test-key")
    monkeypatch.delenv("NITO_AI_OPENAI_MODEL", raising=False)

    config = load_provider_configs()["openai"]

    assert config.enabled is True
    assert config.model == ""


@pytest.mark.anyio
async def test_cloud_provider_requires_server_policy_and_request_consent(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "false")
    gateway = AIProviderGateway({"openai": _config("openai")})

    with pytest.raises(ProviderError, match="server-side enablement"):
        await gateway.generate(_request(allow_cloud=True))


@pytest.mark.anyio
async def test_cloud_provider_requires_explicit_request_consent(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:test-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    gateway = AIProviderGateway({"openai": _config("openai")})

    with pytest.raises(ProviderError, match="explicit request consent"):
        await gateway.generate(_request(allow_cloud=False))


@pytest.mark.anyio
async def test_gateway_falls_back_after_transient_provider_failure(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "openai:first-model")
    monkeypatch.setenv("NITO_AI_FALLBACKS", "anthropic:second-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            if self.config.name == "openai":
                raise ProviderError("temporary outage", retryable=True)
            return ProviderResult(
                content="safe result",
                usage=TokenUsage(input_tokens=12, output_tokens=7, total_tokens=19),
            )

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    gateway = AIProviderGateway({
        "openai": _config("openai"),
        "anthropic": _config("anthropic", "anthropic", "second-model"),
    })

    response = await gateway.generate(_request(allow_cloud=True))

    assert response.provider == "anthropic"
    assert response.model == "second-model"
    assert response.fallback_used is True
    assert response.usage.total_tokens == 19


@pytest.mark.anyio
async def test_gateway_enforces_global_output_token_limit(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "ollama:local-model")
    monkeypatch.setenv("NITO_AI_MAX_OUTPUT_TOKENS", "64")
    gateway = AIProviderGateway({"ollama": _config("ollama", "ollama", "local-model")})

    with pytest.raises(ProviderError, match="configured policy"):
        await gateway.generate(_request(max_tokens=100))


@pytest.mark.anyio
async def test_local_provider_does_not_require_cloud_consent(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "ollama:local-model")
    monkeypatch.delenv("NITO_AI_CLOUD_ENABLED", raising=False)
    monkeypatch.setenv("NITO_AI_MAX_ESTIMATED_COST_USD", "0")

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            return ProviderResult("local result", TokenUsage(total_tokens=5))

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    gateway = AIProviderGateway({"ollama": _config("ollama", "ollama", "local-model")})

    response = await gateway.generate(_request())

    assert response.provider == "ollama"
    assert response.content == "local result"



@pytest.mark.anyio
async def test_reporting_route_uses_one_attempt_and_caps_provider_timeout(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_REPORTING", "openai:first-model")
    monkeypatch.setenv("NITO_AI_FALLBACKS", "anthropic:second-model")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    calls = []

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            calls.append(self.config)
            raise ProviderError("temporary reporting outage", retryable=True)

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    gateway = AIProviderGateway({
        "openai": _config("openai"),
        "anthropic": _config("anthropic", "anthropic", "second-model"),
    })
    request = AIRequest(
        task_type="reporting",
        messages=[ChatMessage(role="user", content="Summarize supplied findings")],
        max_tokens=100,
        allow_cloud=True,
    )

    with pytest.raises(ProviderError, match="temporary reporting outage"):
        await gateway.generate(request)

    assert len(calls) == 1
    assert calls[0].name == "openai"
    assert calls[0].timeout_seconds == 20

@pytest.mark.anyio
async def test_remote_ollama_requires_server_policy_and_request_consent(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "ollama:remote-model")
    monkeypatch.setenv("NITO_AI_FALLBACKS", "")
    monkeypatch.setenv("NITO_AI_MAX_OUTPUT_TOKENS", "4096")
    remote_ollama = ProviderConfig(
        name="ollama",
        kind="ollama",
        base_url="https://ollama.example",
        model="remote-model",
        enabled=True,
    )
    gateway = AIProviderGateway({"ollama": remote_ollama})

    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "false")
    with pytest.raises(ProviderError, match="server-side enablement"):
        await gateway.generate(_request(allow_cloud=True))

    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    with pytest.raises(ProviderError, match="explicit request consent"):
        await gateway.generate(_request(allow_cloud=False))


@pytest.mark.anyio
async def test_remote_ollama_cloud_request_redacts_sensitive_content(monkeypatch):
    monkeypatch.setenv("NITO_AI_ROUTE_PLANNING", "ollama:remote-model")
    monkeypatch.setenv("NITO_AI_FALLBACKS", "")
    monkeypatch.setenv("NITO_AI_MAX_OUTPUT_TOKENS", "4096")
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "true")
    captured = {}

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        async def generate(self, request):
            captured["config"] = self.config
            captured["request"] = request
            return ProviderResult("safe result", TokenUsage(total_tokens=5))

    monkeypatch.setattr("app.ai.router.HTTPProvider", FakeProvider)
    remote_ollama = ProviderConfig(
        name="ollama",
        kind="ollama",
        base_url="https://ollama.example",
        model="remote-model",
        enabled=True,
    )
    gateway = AIProviderGateway({"ollama": remote_ollama})
    request = AIRequest(
        task_type="planning",
        messages=[
            ChatMessage(role="user", content="api_key=private-secret-value")
        ],
        max_tokens=100,
        allow_cloud=True,
    )

    response = await gateway.generate(request)

    assert response.provider == "ollama"
    assert captured["config"].base_url == "https://ollama.example"
    assert "private-secret-value" not in captured["request"].messages[0].content
    assert "[REDACTED]" in captured["request"].messages[0].content




def test_redaction_removes_quoted_credentials_with_whitespace():
    value = 'password: "a long private password" client_secret: \'another secret value\''
    result = redact_sensitive_text(value)

    assert "a long private password" not in result
    assert "another secret value" not in result
    assert result.count("[REDACTED]") == 2
