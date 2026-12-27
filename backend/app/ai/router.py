import asyncio
import ipaddress
import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.ai.config import ProviderConfig, load_provider_configs
from app.ai.privacy import redact_sensitive_text
from app.ai.providers import HTTPProvider, ProviderError, ProviderResult
from app.ai.schemas import AIRequest, AIResponse, ChatMessage
from app.ai.usage import UsageTracker


@dataclass(frozen=True)
class Route:
    provider: str
    model: str


class AIProviderGateway:
    """Routes requests across configured cloud and local providers."""

    def __init__(self, configs: dict[str, ProviderConfig] | None = None, usage: UsageTracker | None = None):
        self.configs = configs if configs is not None else load_provider_configs()
        self.usage = usage or UsageTracker()

    def _route(self, task_type: str) -> list[Route]:
        configured = os.getenv(f"NITO_AI_ROUTE_{task_type.upper()}")
        fallback = os.getenv("NITO_AI_FALLBACKS", "")
        entries = ([configured] if configured else []) + [
            item.strip() for item in fallback.split(",") if item.strip()
        ]
        if not entries:
            provider_name = os.getenv("NITO_AI_DEFAULT_PROVIDER", "ollama")
            config = self.configs.get(provider_name)
            if config and config.enabled:
                entries = [f"{provider_name}:{config.model}"]

        routes = []
        for entry in entries:
            provider_name, separator, model = entry.partition(":")
            config = self.configs.get(provider_name)
            if separator and model and config and config.enabled:
                routes.append(Route(provider_name, model))
        if not routes:
            raise ProviderError("No AI provider is configured for this task")

        unique = []
        seen = set()
        for route in routes:
            key = (route.provider, route.model)
            if key not in seen:
                unique.append(route)
                seen.add(key)
        return unique[:4]

    @staticmethod
    def _is_local_ollama(config: ProviderConfig) -> bool:
        if config.kind != "ollama":
            return False
        hostname = urlsplit(config.base_url).hostname
        if hostname == "localhost":
            return True
        try:
            return hostname is not None and ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            return False

    async def generate(self, request: AIRequest) -> AIResponse:
        try:
            max_tokens = int(os.getenv("NITO_AI_MAX_OUTPUT_TOKENS", "4096"))
        except ValueError as exc:
            raise ProviderError("NITO_AI_MAX_OUTPUT_TOKENS must be an integer") from exc
        if not 1 <= max_tokens <= 8192:
            raise ProviderError("NITO_AI_MAX_OUTPUT_TOKENS must be between 1 and 8192")
        if request.max_tokens > max_tokens:
            raise ProviderError("Requested output token limit exceeds the configured policy")

        routes = self._route(request.task_type)
        cloud_enabled = os.getenv("NITO_AI_CLOUD_ENABLED", "false").casefold() in {"1", "true", "yes"}
        last_error = None
        is_reporting = request.task_type == "reporting"
        max_attempts = 1 if is_reporting else 2
        for index, route in enumerate(routes):
            config = self.configs[route.provider]
            is_local = self._is_local_ollama(config)
            if not is_local and not (cloud_enabled and request.allow_cloud):
                last_error = ProviderError(
                    "Cloud AI requires server-side enablement and explicit request consent"
                )
                continue

            messages = request.messages
            if not is_local:
                messages = [
                    ChatMessage(role=item.role, content=redact_sensitive_text(item.content))
                    for item in messages
                ]
            safe_request = request.model_copy(update={"messages": messages})
            provider_timeout = (
                min(config.timeout_seconds, 20.0)
                if is_reporting
                else config.timeout_seconds
            )
            provider_config = ProviderConfig(
                **{
                    **config.__dict__,
                    "model": route.model,
                    "timeout_seconds": provider_timeout,
                }
            )
            provider = HTTPProvider(provider_config)

            for attempt in range(max_attempts):
                try:
                    result: ProviderResult = await provider.generate(safe_request)
                    estimated = self.usage.record(route.provider, route.model, result.usage)
                    return AIResponse(
                        provider=route.provider,
                        model=route.model,
                        content=result.content,
                        usage=result.usage,
                        estimated_cost_usd=estimated,
                        fallback_used=index > 0,
                    )
                except ProviderError as exc:
                    last_error = exc
                    if not exc.retryable or attempt == max_attempts - 1:
                        break
                    await asyncio.sleep(0.2 * (attempt + 1))
            if is_reporting:
                break

        raise ProviderError(str(last_error or "AI request failed")) from None


gateway = AIProviderGateway()
