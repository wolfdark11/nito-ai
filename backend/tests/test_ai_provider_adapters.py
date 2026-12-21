import json

import pytest

from app.ai.config import ProviderConfig
from app.ai.providers import HTTPProvider


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.payload


@pytest.mark.parametrize(
    "kind,payload,expected_content",
    [
        ("openai", {"choices": [{"message": {"content": "openai ok"}}], "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}}, "openai ok"),
        ("anthropic", {"content": [{"type": "text", "text": "anthropic ok"}], "usage": {"input_tokens": 2, "output_tokens": 3}}, "anthropic ok"),
        ("gemini", {"candidates": [{"content": {"parts": [{"text": "gemini ok"}]}}], "usageMetadata": {"promptTokenCount": 2, "candidatesTokenCount": 3, "totalTokenCount": 5}}, "gemini ok"),
        ("ollama", {"message": {"content": "ollama ok"}, "prompt_eval_count": 2, "eval_count": 3}, "ollama ok"),
    ],
)
def test_provider_adapters_parse_native_response_shapes(monkeypatch, kind, payload, expected_content):
    config = ProviderConfig(
        name=kind,
        kind=kind,
        base_url="http://127.0.0.1:11434" if kind == "ollama" else "https://provider.example/v1",
        model="test-model",
        api_key="test-key",
        enabled=True,
    )
    class FakeOpener:
        def open(self, request, timeout):
            return FakeResponse(payload)

    monkeypatch.setattr("urllib.request.build_opener", lambda *handlers: FakeOpener())

    from app.ai.schemas import AIRequest, ChatMessage
    result = HTTPProvider(config)._send(AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="test")],
        max_tokens=32,
    ))

    assert result.content == expected_content
    assert result.usage.input_tokens == 2
    assert result.usage.output_tokens == 3


def test_openai_adapter_sends_expected_model_and_messages(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["headers"] = dict(request.header_items())
        captured["body"] = json.loads(request.data)
        captured["timeout"] = timeout
        return FakeResponse({
            "choices": [{"message": {"content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })

    class FakeOpener:
        def open(self, request, timeout):
            return fake_urlopen(request, timeout)

    monkeypatch.setattr("urllib.request.build_opener", lambda *handlers: FakeOpener())
    config = ProviderConfig(
        name="openai",
        kind="openai",
        base_url="https://api.example/v1",
        model="chosen-model",
        api_key="secret-key",
        timeout_seconds=12,
        enabled=True,
    )
    from app.ai.schemas import AIRequest, ChatMessage
    HTTPProvider(config)._send(AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="hello")],
        max_tokens=64,
    ))

    assert captured["url"] == "https://api.example/v1/chat/completions"
    assert captured["body"]["model"] == "chosen-model"
    assert captured["body"]["max_tokens"] == 64
    assert captured["timeout"] == 12
    assert captured["headers"]["Authorization"] == "Bearer secret-key"


def test_gemini_api_key_is_sent_in_header_not_url(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["headers"] = dict(request.header_items())
        return FakeResponse({
            "candidates": [{"content": {"parts": [{"text": "ok"}]}}],
            "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
        })

    class FakeOpener:
        def open(self, request, timeout):
            return fake_urlopen(request, timeout)

    monkeypatch.setattr("urllib.request.build_opener", lambda *handlers: FakeOpener())
    config = ProviderConfig(
        name="gemini",
        kind="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        model="test-model",
        api_key="gemini-secret",
        enabled=True,
    )
    from app.ai.schemas import AIRequest, ChatMessage
    HTTPProvider(config)._send(AIRequest(
        task_type="planning",
        messages=[ChatMessage(role="user", content="hello")],
    ))

    assert "key=" not in captured["url"]
    assert "gemini-secret" not in captured["url"]
    assert captured["headers"]["X-goog-api-key"] == "gemini-secret"


def test_provider_redirect_handler_refuses_redirects():
    from app.ai.providers import _NoRedirectHandler

    handler = _NoRedirectHandler()
    redirected = handler.redirect_request(
        None, None, 302, "Found", {}, "https://attacker.example/collect"
    )

    assert redirected is None
