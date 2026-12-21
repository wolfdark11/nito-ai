import os
from dataclasses import dataclass

from app.ai.config import ProviderConfig, load_provider_configs
from app.ai.providers import HTTPProvider, ProviderError, ProviderResult
from app.ai.schemas import AIRequest, AIResponse
from app.ai.usage import UsageTracker
from app.ai.privacy import redact_sensitive_text


@dataclass(frozen=True)
class Route:
    provider: str
    model: str


class AIProviderGateway:
    """Routes model requests across configured providers with bounded fallback."""

    def __init__(self, configs: dict[str, ProviderConfig] | None = None, usage: UsageTracker | None = None):
        self.configs = configs if configs is not None else load_provider_configs()
        self.providers = {name: HTTPProvider(config) for name, config in self.configs.items() if config.enabled}
        self.usage = usage or UsageTracker()

    def _route(self, task_type: str) -> list[Route]:
        configured = os.getenv(f"NITO_AI_ROUTE_{task_type.upper()}")
        fallback = os.getenv("NITO_AI_FALLBACKS", "")
        entries = ([configured] if configured else []) + [item.strip() for item in fallback.split(",") if item.strip()]
        if not entries:
            provider = os.getenv("NITO_AI_DEFAULT_PROVIDER", "ollama")
            config = self.configs.get(provider)
            if config and config.enabled:
                entries = [f"{provider}:{config.model}"]
        routes = []
        for entry in entries:
            provider, separator, model = entry.partition(":")
            config = self.configs.get(provider)
            if separator and model and config and config.enabled and provider in self.providers:
                routes.append(Route(provider, model))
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

    async def generate(self, request: AIRequest) -> AIResponse:
        routes = self._route(request.task_type)
        last_error = None
        for index, route in enumerate(routes):
            config = self.configs[route.provider]
            if config.kind != "ollama" and not request.allow_cloud:
                last_error = ProviderError("Cloud AI use requires explicit allow_cloud consent")
                break
            provider = self.providers[route.provider]
            original_model = config.model
            provider.config = ProviderConfig(**{**config.__dict__, "model": route.model})
            messages = request.messages
            if route.provider != "ollama":
                from app.ai.schemas import ChatMessage
                messages = [ChatMessage(role=item.role, content=redact_sensitive_text(item.content)) for item in messages]
            safe_request = request.model_copy(update={"messages": messages})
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
                if not exc.retryable:
                    continue
            finally:
                provider.config = config
        raise ProviderError(str(last_error or "AI request failed")) from None


gateway = AIProviderGateway()
