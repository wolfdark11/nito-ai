import asyncio
import json
import urllib.error
import urllib.request
from dataclasses import dataclass

from app.ai.config import ProviderConfig
from app.ai.schemas import AIRequest, TokenUsage


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward provider credentials to a redirect destination.
        return None


class ProviderError(RuntimeError):
    def __init__(self, message: str, *, retryable: bool = False, status_code: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code


@dataclass
class ProviderResult:
    content: str
    usage: TokenUsage


class HTTPProvider:
    """Small stdlib HTTP adapter for OpenAI, Anthropic, Gemini and Ollama APIs."""

    def __init__(self, config: ProviderConfig):
        self.config = config

    def _request_payload(self, request: AIRequest):
        messages = [{"role": item.role, "content": item.content} for item in request.messages]
        kind = self.config.kind
        if kind == "openai":
            return {
                "url": f"{self.config.base_url}/chat/completions",
                "headers": {"Authorization": f"Bearer {self.config.api_key}"},
                "body": {
                    "model": self.config.model,
                    "messages": messages,
                    "max_tokens": request.max_tokens,
                    "temperature": request.temperature,
                },
            }
        if kind == "anthropic":
            system = "\n".join(item.content for item in request.messages if item.role == "system")
            chat = [{"role": item.role, "content": item.content} for item in request.messages if item.role != "system"]
            body = {"model": self.config.model, "messages": chat, "max_tokens": request.max_tokens, "temperature": request.temperature}
            if system:
                body["system"] = system
            return {
                "url": f"{self.config.base_url}/messages",
                "headers": {"x-api-key": self.config.api_key, "anthropic-version": "2023-06-01"},
                "body": body,
            }
        if kind == "gemini":
            contents = []
            system_parts = []
            for item in request.messages:
                if item.role == "system":
                    system_parts.append(item.content)
                else:
                    contents.append({"role": "model" if item.role == "assistant" else "user", "parts": [{"text": item.content}]})
            body = {"contents": contents, "generationConfig": {"maxOutputTokens": request.max_tokens, "temperature": request.temperature}}
            if system_parts:
                body["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
            return {
                "url": f"{self.config.base_url}/models/{self.config.model}:generateContent",
                "headers": {"x-goog-api-key": self.config.api_key},
                "body": body,
            }
        if kind == "ollama":
            return {
                "url": f"{self.config.base_url}/api/chat",
                "headers": {},
                "body": {"model": self.config.model, "messages": messages, "stream": False, "options": {"num_predict": request.max_tokens, "temperature": request.temperature}},
            }
        raise ProviderError("Unsupported AI provider type")

    def _send(self, request: AIRequest) -> ProviderResult:
        details = self._request_payload(request)
        payload = json.dumps(details["body"]).encode("utf-8")
        headers = {"Content-Type": "application/json", **details["headers"]}
        http_request = urllib.request.Request(details["url"], data=payload, headers=headers, method="POST")
        try:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(http_request, timeout=self.config.timeout_seconds) as response:
                raw_response = response.read(2_000_001)
                if len(raw_response) > 2_000_000:
                    raise ProviderError(f"Provider '{self.config.name}' response exceeded the size limit")
                data = json.loads(raw_response)
        except urllib.error.HTTPError as exc:
            retryable = exc.code in {408, 425, 429} or 500 <= exc.code <= 599
            raise ProviderError(f"Provider '{self.config.name}' returned HTTP {exc.code}", retryable=retryable, status_code=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"Provider '{self.config.name}' request failed", retryable=True) from None
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ProviderError(f"Provider '{self.config.name}' returned invalid JSON") from None

        try:
            if self.config.kind == "openai":
                content = data["choices"][0]["message"]["content"]
                usage_data = data.get("usage", {})
                usage = TokenUsage(input_tokens=usage_data.get("prompt_tokens", 0), output_tokens=usage_data.get("completion_tokens", 0), total_tokens=usage_data.get("total_tokens", 0))
            elif self.config.kind == "anthropic":
                content = "".join(block.get("text", "") for block in data.get("content", []) if block.get("type") == "text")
                usage_data = data.get("usage", {})
                usage = TokenUsage(input_tokens=usage_data.get("input_tokens", 0), output_tokens=usage_data.get("output_tokens", 0), total_tokens=usage_data.get("input_tokens", 0) + usage_data.get("output_tokens", 0))
            elif self.config.kind == "gemini":
                content = "".join(part.get("text", "") for part in data["candidates"][0]["content"]["parts"])
                usage_data = data.get("usageMetadata", {})
                usage = TokenUsage(input_tokens=usage_data.get("promptTokenCount", 0), output_tokens=usage_data.get("candidatesTokenCount", 0), total_tokens=usage_data.get("totalTokenCount", 0))
            else:
                content = data["message"]["content"]
                usage_data = data.get("prompt_eval_count", 0)
                output_count = data.get("eval_count", 0)
                usage = TokenUsage(input_tokens=usage_data, output_tokens=output_count, total_tokens=usage_data + output_count)
            if not isinstance(content, str) or not content.strip():
                raise ValueError("empty content")
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ProviderError(f"Provider '{self.config.name}' returned an unsupported response shape") from None
        return ProviderResult(content=content, usage=usage)

    async def generate(self, request: AIRequest) -> ProviderResult:
        return await asyncio.to_thread(self._send, request)
