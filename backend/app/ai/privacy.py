import re

_SECRET_PATTERNS = (
    # Handles plain text, JSON, and YAML-style key/value pairs, including quoted keys.
    re.compile(
        r"""(?i)(["']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|client[_-]?secret|nito[_-]?approval[_-]?key)["']?\s*[:=]\s*)(?:"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^,\s;}]+)"""
    ),
    re.compile(r"(?i)bearer\s+[a-z0-9._~+/-]+=*"),
    re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
)


def redact_sensitive_text(value: str) -> str:
    """Redact common credential formats before any cloud-provider request."""
    redacted = value
    for index, pattern in enumerate(_SECRET_PATTERNS):
        if index == 0:
            redacted = pattern.sub(lambda match: f"{match.group(1)}[REDACTED]", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted
