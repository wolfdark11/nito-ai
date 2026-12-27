from collections import defaultdict
from math import isfinite
from threading import Lock

from app.ai.schemas import TokenUsage


class UsageTracker:
    """Process-local token accounting with optional operator-supplied price rates."""

    def __init__(self):
        self._lock = Lock()
        self._totals = defaultdict(lambda: {"input_tokens": 0, "output_tokens": 0, "requests": 0, "estimated_cost_usd": 0.0})

    def record(self, provider: str, model: str, usage: TokenUsage) -> float | None:
        from os import getenv
        prefix = f"NITO_AI_PRICE_{provider.upper()}_{model.upper().replace('-', '_').replace('.', '_')}"
        input_rate = getenv(f"{prefix}_INPUT_PER_MILLION")
        output_rate = getenv(f"{prefix}_OUTPUT_PER_MILLION")
        estimated = None
        if input_rate is not None and output_rate is not None:
            try:
                input_price = float(input_rate)
                output_price = float(output_rate)
                if (
                    not isfinite(input_price)
                    or not isfinite(output_price)
                    or input_price < 0
                    or output_price < 0
                ):
                    raise ValueError("Rates must be finite and non-negative")
                candidate = (
                    usage.input_tokens * input_price
                    + usage.output_tokens * output_price
                ) / 1_000_000
                if isfinite(candidate):
                    estimated = candidate
            except ValueError:
                estimated = None
        with self._lock:
            item = self._totals[f"{provider}:{model}"]
            item["input_tokens"] += usage.input_tokens
            item["output_tokens"] += usage.output_tokens
            item["requests"] += 1
            if estimated is not None:
                item["estimated_cost_usd"] += estimated
        return estimated

    def snapshot(self):
        with self._lock:
            return {key: dict(value) for key, value in self._totals.items()}
