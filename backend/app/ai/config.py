import os
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv import load_dotenv


load_dotenv()


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    kind: str
    base_url: str
    model: str
    api_key: str | None = None
    timeout_seconds: float = 30.0
    enabled: bool = True


def _positive_float(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not 1 <= value <= 180:
        raise ValueError(f"{name} must be between 1 and 180")
    return value


def _provider(name: str, kind: str, base_url: str, model: str, key_name: str):
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid base URL configured for AI provider '{name}'")
    if parsed.scheme != "https" and not (
        name == "ollama" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        raise ValueError(f"AI provider '{name}' must use HTTPS")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError(f"AI provider '{name}' base URL cannot contain credentials, query, or fragment")
    key = os.getenv(key_name)
    # Cloud routes may supply their model independently. Local Ollama still
    # needs a model configured because it has no API credential to signal readiness.
    enabled = bool(model) if name == "ollama" else bool(key)
    return ProviderConfig(
        name=name,
        kind=kind,
        base_url=base_url.rstrip("/"),
        model=model,
        api_key=key,
        timeout_seconds=_positive_float("NITO_AI_TIMEOUT_SECONDS", 30),
        enabled=enabled,
    )


def load_provider_configs() -> dict[str, ProviderConfig]:
    return {
        "openai": _provider(
            "openai", "openai", os.getenv("NITO_AI_OPENAI_BASE_URL", "https://api.openai.com/v1"),
            os.getenv("NITO_AI_OPENAI_MODEL", ""), "NITO_AI_OPENAI_API_KEY",
        ),
        "anthropic": _provider(
            "anthropic", "anthropic", os.getenv("NITO_AI_ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"),
            os.getenv("NITO_AI_ANTHROPIC_MODEL", ""), "NITO_AI_ANTHROPIC_API_KEY",
        ),
        "gemini": _provider(
            "gemini", "gemini", os.getenv("NITO_AI_GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta"),
            os.getenv("NITO_AI_GEMINI_MODEL", ""), "NITO_AI_GEMINI_API_KEY",
        ),
        "ollama": _provider(
            "ollama", "ollama", os.getenv("NITO_AI_OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
            os.getenv("NITO_AI_OLLAMA_MODEL", ""), "NITO_AI_OLLAMA_API_KEY",
        ),
        "compatible": _provider(
            "compatible", "openai", os.getenv("NITO_AI_COMPATIBLE_BASE_URL", "https://api.openai.com/v1"),
            os.getenv("NITO_AI_COMPATIBLE_MODEL", ""), "NITO_AI_COMPATIBLE_API_KEY",
        ),
    }
