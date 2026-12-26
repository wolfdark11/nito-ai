import re


MAX_ERROR_MESSAGE_LENGTH = 2000

_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|password|"
    r"passwd|secret|client[_-]?secret|nito[_-]?approval[_-]?key)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_AUTHORIZATION_HEADER = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"
)
_BEARER_TOKEN = re.compile(r"(?i)\bbearer\s+[^\s,;]+")


def sanitize_error_message(
    error: BaseException | str,
    *,
    max_length: int = MAX_ERROR_MESSAGE_LENGTH,
) -> str:
    """Redact common credential forms and bound persisted error text."""
    message = str(error).replace("\r", " ").replace("\n", " ").strip()
    if not message:
        message = (
            error.__class__.__name__
            if isinstance(error, BaseException)
            else "Unspecified error"
        )

    message = _AUTHORIZATION_HEADER.sub(r"\1[REDACTED]", message)
    message = _BEARER_TOKEN.sub("Bearer [REDACTED]", message)
    message = _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", message)

    if len(message) > max_length:
        message = message[: max_length - 3] + "..."

    return message
