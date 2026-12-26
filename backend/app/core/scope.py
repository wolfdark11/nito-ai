import ipaddress
import os
import re
import socket


SCOPE_ENV_VAR = "NITO_SECURITY_ALLOWED_DOMAINS"
MAX_SCOPE_DOMAINS = 100


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Domain values must be strings")

    if len(value) > 254:
        raise ValueError("Domain name exceeds the maximum supported length")

    value = value.strip()
    if value.endswith("."):
        value = value[:-1]
    if not value or value.endswith("."):
        raise ValueError("A valid exact domain name is required")

    try:
        domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("A valid IDNA domain name is required") from exc

    if len(domain) > 253 or "*" in domain:
        raise ValueError("A valid exact domain name is required")

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not accepted as domain names")

    try:
        socket.inet_aton(domain)
    except OSError:
        pass
    else:
        raise ValueError("Non-canonical IPv4 address forms are not accepted")

    labels = domain.split(".")
    if all(label.isdigit() for label in labels):
        raise ValueError("Numeric IP-like hostnames are not accepted")
    if len(labels) < 2 or any(
        not label
        or len(label) > 63
        or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
        for label in labels
    ):
        raise ValueError("A valid fully-qualified domain name is required")

    return domain


def configured_scope_domains() -> set[str]:
    raw_scope = os.environ.get(SCOPE_ENV_VAR, "")
    if not raw_scope.strip():
        raise ValueError(
            f"Server-side security scope is not configured ({SCOPE_ENV_VAR})"
        )

    values = [value.strip() for value in raw_scope.split(",")]
    if any(not value for value in values):
        raise ValueError("Server-side security scope contains an empty domain")
    if len(values) > MAX_SCOPE_DOMAINS:
        raise ValueError(
            f"Server-side security scope cannot exceed {MAX_SCOPE_DOMAINS} domains"
        )

    return {normalize_domain(value) for value in values}
