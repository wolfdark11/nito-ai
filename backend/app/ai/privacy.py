import re

_SECRET_PATTERNS = (
    # Handles plain text, JSON, and YAML-style key/value pairs, including quoted keys.
    re.compile(
        r"""(?i)(["']?(?:api[\s_-]?key|x-api-key|x-auth-token|access[_-]?token|refresh[_-]?token|session[_-]?token|id[_-]?token|auth[_-]?token|oauth[_-]?token|csrf[_-]?token|aws_session_token|password|passwd|client[_-]?secret|secret[_-]?key|secret|nito[_-]?approval[_-]?key|authorization|credential|private[_-]?key|aws_access_key_id|aws_secret_access_key)["']?\s*[:=]\s*)(?:(?:bearer|basic)\s+)?(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,\s;}]+)"""
    ),
    re.compile(r"(?i)bearer\s+[a-z0-9._~+/-]+=*"),
    re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    # Common provider and source-control token formats that may appear without a key label.
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bya29\.[A-Za-z0-9._-]{20,}\b"),
)


def redact_sensitive_text(value: str) -> str:
    """Redact common credential formats before any cloud-provider request."""
    redacted = value
    for index, pattern in enumerate(_SECRET_PATTERNS):
        if index == 0:
            redacted = pattern.sub(lambda match: f"{match.group(1)}[REDACTED]", redacted)
        elif index == 2:
            redacted = pattern.sub(lambda match: f"{match.group(1)}[REDACTED]@", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted
