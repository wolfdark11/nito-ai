import asyncio
import base64
import binascii
import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

from app.agents.registry import Agent
from app.core.scope import configured_scope_domains
from app.models.task import Task
from app.agents.web_security_headers import (
    SECURITY_HEADERS,
    _inspect_https_target,
    _normalize_target,
)


AGENT_ID = "nito-web-application-audit-001"
AGENT_NAME = "NITO Web Application Audit"
AGENT_CAPABILITIES = ["web_application_audit", "web_application_security_review"]
MAX_AUDITED_COOKIES = 20
MIN_HSTS_MAX_AGE_SECONDS = 15_552_000


def _finding(
    title: str,
    severity: str,
    description: str,
    evidence: str,
    recommendation: str,
) -> dict:
    return {
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _is_valid_csp_nonce_or_hash_source(source: str) -> bool:
    if not (source.startswith("'") and source.endswith("'")):
        return False
    token = source[1:-1]
    if token.startswith("nonce-"):
        encoded = token[6:]
        expected_length = 16
    else:
        match = re.fullmatch(r"(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})", token)
        if match is None:
            return False
        algorithm, encoded = match.groups()
        expected_length = {"sha256": 32, "sha384": 48, "sha512": 64}[algorithm]
    if not encoded or len(encoded.rstrip("=")) % 4 == 1:
        return False
    unpadded = encoded.rstrip("=")
    supplied_padding = len(encoded) - len(unpadded)
    required_padding = (-len(unpadded)) % 4
    if supplied_padding not in (0, required_padding):
        return False
    try:
        decoded = base64.b64decode(
            unpadded + ("=" * required_padding),
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError):
        return False
    return bool(decoded) and (
        len(decoded) >= expected_length
        if token.startswith("nonce-")
        else len(decoded) == expected_length
    )


def _analyze_csp(value: str) -> list[dict]:
    directives = {}
    for raw_directive in value.split(";"):
        parts = raw_directive.strip().split()
        if parts:
            directive_name = parts[0].casefold()
            if directive_name not in directives:
                # Preserve source-expression case: nonce and hash values are case-sensitive.
                directives[directive_name] = set(parts[1:])

    script_eval_sources = directives.get(
        "script-src",
        directives.get("default-src", set()),
    )
    script_element_sources = directives.get(
        "script-src-elem",
        directives.get("script-src", directives.get("default-src", set())),
    )
    findings = []
    if "'unsafe-eval'" in script_eval_sources:
        findings.append(
            _finding(
                "Content Security Policy permits unsafe script evaluation",
                "high",
                "The effective script source policy includes unsafe-eval.",
                "Content-Security-Policy script sources include unsafe-eval.",
                "Remove unsafe-eval and use safer application patterns.",
            )
        )
    has_nonce_or_hash = any(
        _is_valid_csp_nonce_or_hash_source(source)
        for source in script_element_sources
    )
    if "'unsafe-inline'" in script_element_sources and not has_nonce_or_hash:
        findings.append(
            _finding(
                "Content Security Policy permits inline scripts",
                "medium",
                "The effective script source policy includes unsafe-inline.",
                "Content-Security-Policy script sources include unsafe-inline.",
                "Prefer nonces or hashes and remove unsafe-inline where practical.",
            )
        )
    if "*" in script_element_sources:
        findings.append(
            _finding(
                "Content Security Policy allows scripts from any source",
                "high",
                "The effective script source policy contains a wildcard source.",
                "Content-Security-Policy script sources include a wildcard.",
                "Restrict script sources to explicit trusted origins.",
            )
        )
    return findings


def _analyze_response(result: dict) -> tuple[list[dict], int]:
    headers = result.get("headers", {})
    cookie_headers = result.get("set_cookie_headers", [])
    findings = []
    parsed_cookie_count = 0

    hsts = headers.get("strict-transport-security")
    if isinstance(hsts, str):
        match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if match is None or int(match.group(1)) < MIN_HSTS_MAX_AGE_SECONDS:
            findings.append(
                _finding(
                    "HSTS max-age is missing or shorter than the baseline",
                    "medium",
                    "The HTTPS Strict-Transport-Security policy does not meet the configured minimum duration.",
                    "Strict-Transport-Security max-age is absent or below 15552000 seconds.",
                    "Set an HSTS max-age of at least 15552000 seconds after confirming HTTPS coverage.",
                )
            )

    csp = headers.get("content-security-policy")
    if isinstance(csp, str):
        findings.extend(_analyze_csp(csp))

    for raw_cookie in cookie_headers[:MAX_AUDITED_COOKIES]:
        parsed = SimpleCookie()
        try:
            parsed.load(raw_cookie)
        except CookieError:
            continue
        for morsel in parsed.values():
            parsed_cookie_count += 1
            missing = []
            if morsel["secure"] is not True:
                missing.append("Secure")
            if morsel["httponly"] is not True:
                missing.append("HttpOnly")
            if morsel["samesite"].casefold() not in {"lax", "strict", "none"}:
                missing.append("SameSite")
            if missing:
                severity = "high" if "Secure" in missing else "medium"
                findings.append(
                    _finding(
                        "Cookie is missing security attributes",
                        severity,
                        "A Set-Cookie response omitted one or more recommended security attributes.",
                        "Missing cookie attributes: " + ", ".join(missing),
                        "Set Secure and HttpOnly where appropriate, and choose an explicit SameSite policy.",
                    )
                )

    truncated_headers = result.get("truncated_headers", [])
    if truncated_headers:
        findings.append(
            _finding(
                "Response header inspection was truncated",
                "info",
                "One or more selected response headers exceeded the bounded value-size limit.",
                "Truncated headers: " + ", ".join(sorted(set(truncated_headers))),
                "Review long response header values separately before treating their policy analysis as complete.",
            )
        )

    if result.get("cookie_headers_truncated") or result.get("cookie_values_truncated"):
        findings.append(
            _finding(
                "Cookie audit reached its inspection limit",
                "info",
                f"At most {MAX_AUDITED_COOKIES} Set-Cookie headers were inspected, and individual values were capped at 2048 characters.",
                "The Set-Cookie header-count or value-size inspection limit was reached; cookie findings may be incomplete.",
                "Review the complete cookie inventory separately if the application sets many cookies.",
            )
        )

    allow_origin = headers.get("access-control-allow-origin")
    allow_credentials = headers.get("access-control-allow-credentials", "").strip().casefold()
    if isinstance(allow_origin, str) and allow_origin.strip() == "*":
        severity = "high" if allow_credentials == "true" else "medium"
        findings.append(
            _finding(
                "CORS allows every origin",
                severity,
                "The response permits cross-origin requests from any origin.",
                "Access-Control-Allow-Origin is set to wildcard.",
                "Restrict allowed origins to the exact trusted origins required by the application.",
            )
        )

    disclosed_headers = [
        name for name in ("server", "x-powered-by")
        if isinstance(headers.get(name), str) and headers[name].strip()
    ]
    if disclosed_headers:
        findings.append(
            _finding(
                "Web server technology headers are exposed",
                "low",
                "The response exposes implementation-identifying response headers.",
                "Present headers: " + ", ".join(disclosed_headers),
                "Remove or minimize unnecessary server and framework identification headers.",
            )
        )

    return findings, parsed_cookie_count


async def execute_web_application_audit(agent: Agent, task: Task) -> dict:
    """Perform one scoped, read-only HTTPS request and analyze selected response metadata."""
    parameters = task.input.get("parameters", task.input)
    if not isinstance(parameters, dict):
        raise ValueError("Task parameters must be an object")
    if "authorized_domains" in task.input or "authorized_domains" in parameters:
        raise ValueError(
            "Task-supplied authorized_domains are not accepted; configure scope on the server"
        )

    allowed_domains = configured_scope_domains()
    target_url, request_path = _normalize_target(
        parameters.get("target"), allowed_domains
    )
    result = await asyncio.to_thread(
        _inspect_https_target,
        target_url,
        request_path,
        allowed_domains,
        include_application_headers=True,
    )
    findings, cookie_count = _analyze_response(result)
    missing_headers = result.get("missing_security_headers", [])
    total_findings = len(findings) + len(missing_headers)
    target = urlsplit(target_url).hostname
    safe_headers = {
        key: value
        for key, value in result.get("headers", {}).items()
        if key in SECURITY_HEADERS
        or key in {
            "access-control-allow-origin",
            "access-control-allow-credentials",
        }
    }

    return {
        "success": True,
        "summary": (
            f"Completed a read-only HTTPS application review for {target}; "
            f"identified {total_findings} finding(s)"
        ),
        "output": {
            "audit_type": "read_only_web_application_response",
            "target": target,
            "final_host": result.get("final_host"),
            "status_code": result.get("status_code"),
            "redirect_count": result.get("redirect_count", 0),
            "headers": safe_headers,
            "missing_security_headers": result.get("missing_security_headers", []),
            "cookie_count": cookie_count,
            "header_inspection_limited": bool(result.get("truncated_headers")),
            "cookie_inspection_limited": bool(
                result.get("cookie_headers_truncated")
                or result.get("cookie_values_truncated")
            ),
            "findings": findings,
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "scope_enforced": True,
            "scope_source": "server_configuration",
            "network_activity": "one initial scoped HTTPS GET plus at most three in-scope redirect GETs",
            "response_body_read": False,
            "cookie_values_persisted": False,
        },
    }


def register_web_application_audit(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Read-only HTTPS application response audit for exact "
                    "server-configured domains. Checks selected headers, CORS, "
                    "cookie attributes, and technology disclosure without reading response bodies."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_web_application_audit)
