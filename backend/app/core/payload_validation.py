import json
import math
from typing import Any


MAX_PAYLOAD_BYTES = 64 * 1024
MAX_PAYLOAD_DEPTH = 12
MAX_PAYLOAD_ITEMS = 1000
MAX_PAYLOAD_NODES = 10000
MAX_PAYLOAD_STRING_LENGTH = 8192


def validate_json_payload(
    value: Any,
    *,
    label: str,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> None:
    """Reject unbounded or non-JSON payloads before they reach persistence."""
    pending = [(value, 0)]
    visited_nodes = 0

    while pending:
        current, depth = pending.pop()
        visited_nodes += 1

        if visited_nodes > MAX_PAYLOAD_NODES:
            raise ValueError(f"{label} contains too many values")
        if depth > MAX_PAYLOAD_DEPTH:
            raise ValueError(f"{label} exceeds the maximum nesting depth")

        if isinstance(current, dict):
            if len(current) > MAX_PAYLOAD_ITEMS:
                raise ValueError(f"{label} contains too many object entries")
            for key, child in current.items():
                if not isinstance(key, str):
                    raise ValueError(f"{label} object keys must be strings")
                if len(key) > MAX_PAYLOAD_STRING_LENGTH:
                    raise ValueError(f"{label} contains an overlong object key")
                pending.append((child, depth + 1))
        elif isinstance(current, list):
            if len(current) > MAX_PAYLOAD_ITEMS:
                raise ValueError(f"{label} contains too many array entries")
            pending.extend((child, depth + 1) for child in current)
        elif isinstance(current, str):
            if len(current) > MAX_PAYLOAD_STRING_LENGTH:
                raise ValueError(f"{label} contains an overlong string")
        elif current is None or isinstance(current, (bool, int)):
            continue
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise ValueError(f"{label} must not contain non-finite numbers")
        else:
            raise ValueError(f"{label} must contain only JSON-compatible values")

    try:
        serialized = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{label} must be JSON serializable") from exc

    if len(serialized) > max_bytes:
        raise ValueError(f"{label} cannot exceed {max_bytes} bytes")
