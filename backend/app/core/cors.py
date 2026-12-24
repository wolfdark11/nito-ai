import os
from urllib.parse import urlsplit

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware


def get_cors_origins() -> list[str]:
    """Return a strict allowlist of origins for the authenticated operator dashboard.

    Origins are configured as a comma-separated NITO_CORS_ORIGINS value.
    Wildcards, credentials, paths, query strings, fragments, ambiguous backslash
    or percent-encoded hosts, and non-loopback plain HTTP origins are rejected.
    """
    configured = os.getenv("NITO_CORS_ORIGINS", "")
    origins: list[str] = []

    for value in configured.split(","):
        candidate = value.strip()
        if not candidate:
            continue
        if (
            candidate == "*"
            or any(character.isspace() for character in candidate)
            or chr(92) in candidate
            or "%" in candidate
        ):
            raise ValueError("NITO_CORS_ORIGINS must contain explicit origins only")

        try:
            parsed = urlsplit(candidate)
            scheme = parsed.scheme.lower()
            hostname = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ValueError("NITO_CORS_ORIGINS contains an invalid origin") from exc

        if (
            scheme not in {"https", "http"}
            or not hostname
            or "*" in hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or "@" in parsed.netloc
            or parsed.netloc.endswith(":")
        ):
            raise ValueError("NITO_CORS_ORIGINS must contain valid origin URLs")

        hostname = hostname.lower()
        if scheme == "http" and hostname not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError("Plain HTTP CORS origins are allowed only for loopback")

        if port is not None and not 1 <= port <= 65535:
            raise ValueError("NITO_CORS_ORIGINS contains an invalid port")

        authority = f"[{hostname}]" if ":" in hostname else hostname
        if port is not None and not (
            (scheme == "https" and port == 443)
            or (scheme == "http" and port == 80)
        ):
            authority = f"{authority}:{port}"

        origin = f"{scheme}://{authority}"
        if origin not in origins:
            origins.append(origin)

    return origins


def configure_dashboard_cors(app: FastAPI) -> None:
    """Install the restricted operator dashboard CORS policy when origins are configured."""

    origins = get_cors_origins()
    if not origins:
        return

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["X-Nito-Approval-Key", "Content-Type"],
        max_age=600,
    )
