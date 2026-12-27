from collections import defaultdict
from math import isfinite
from threading import Lock

from app.ai.schemas import TokenUsage


class UsageTracker:
    """Process-local token accounting and atomic estimated-cost reservations."""

    def __init__(self):
        self._lock = Lock()
        self._reserved_cost_usd = 0.0
        self._totals = defaultdict(
            lambda: {
                "input_tokens": 0,
                "output_tokens": 0,
                "requests": 0,
                "estimated_cost_usd": 0.0,
            }
        )

    @staticmethod
    def _price_rates(provider: str, model: str) -> tuple[float, float] | None:
        from os import getenv

        prefix = (
            f"NITO_AI_PRICE_{provider.upper()}_"
            f"{model.upper().replace('-', '_').replace('.', '_')}"
        )
        input_rate = getenv(f"{prefix}_INPUT_PER_MILLION")
        output_rate = getenv(f"{prefix}_OUTPUT_PER_MILLION")
        if input_rate is None or output_rate is None:
            return None
        try:
            input_price = float(input_rate)
            output_price = float(output_rate)
            if (
                not isfinite(input_price)
                or not isfinite(output_price)
                or input_price < 0
                or output_price < 0
            ):
                return None
        except ValueError:
            return None
        return input_price, output_price

    def estimate_cost(
        self, provider: str, model: str, input_tokens: int, output_tokens: int
    ) -> float | None:
        rates = self._price_rates(provider, model)
        if rates is None:
            return None
        input_price, output_price = rates
        estimate = (
            input_tokens * input_price + output_tokens * output_price
        ) / 1_000_000
        return estimate if isfinite(estimate) else None

    def total_estimated_cost(self) -> float:
        with self._lock:
            return sum(
                item["estimated_cost_usd"] for item in self._totals.values()
            )

    def reserve_cost(self, estimate: float, budget: float) -> bool:
        """Atomically reserve worst-case estimated spend before a cloud call."""
        if not isfinite(estimate) or estimate < 0:
            return False
        with self._lock:
            spent = sum(
                item["estimated_cost_usd"] for item in self._totals.values()
            )
            if spent + self._reserved_cost_usd + estimate > budget:
                return False
            self._reserved_cost_usd += estimate
            return True

    def release_cost(self, estimate: float) -> None:
        with self._lock:
            self._reserved_cost_usd = max(
                0.0, self._reserved_cost_usd - estimate
            )

    def record(self, provider: str, model: str, usage: TokenUsage) -> float | None:
        estimated = self.estimate_cost(
            provider, model, usage.input_tokens, usage.output_tokens
        )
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
