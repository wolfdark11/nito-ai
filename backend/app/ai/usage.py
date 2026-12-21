from collections import defaultdict
from threading import Lock

from app.ai.schemas import TokenUsage


class UsageTracker:
    """Process-local token accounting; cost rates are optional environment settings."""

    def __init__(self):
        self._lock = Lock()
        self._totals = defaultdict(lambda: {"input_tokens": 0, "output_tokens": 0, "requests": 0})

    def record(self, provider: str, model: str, usage: TokenUsage) -> float | None:
        from os import getenv
        prefix = f"NITO_AI_PRICE_{provider.upper()}_{model.upper().replace('-', '_').replace('.', '_')}"
        input_rate = getenv(f"{prefix}_INPUT_PER_MILLION")
        output_rate = getenv(f"{prefix}_OUTPUT_PER_MILLION")
        estimated = None
        if input_rate is not None and output_rate is not None:
            try:
                estimated = (
                    usage.input_tokens * float(input_rate)
                    + usage.output_tokens * float(output_rate)
                ) / 1_000_000
            except ValueError:
                estimated = None
        with self._lock:
            item = self._totals[f"{provider}:{model}"]
            item["input_tokens"] += usage.input_tokens
            item["output_tokens"] += usage.output_tokens
            item["requests"] += 1
        return estimated

    def snapshot(self):
        with self._lock:
            return {key: dict(value) for key, value in self._totals.items()}
