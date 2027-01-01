"""Initial conservative, non-destructive validation modules."""

import re
from dataclasses import asdict, dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from app.active_testing.models import (
    OPEN_REDIRECT_CANARY,
    REFLECT_XSS_CANARY,
)


@dataclass(frozen=True)
class ModuleSpec:
    module_id: str
    title: str
    detection_condition: str
    required_evidence: str
    false_positive_conditions: str
    scope_requirements: str
    execution_limits: str
    max_requests: int
    allowed_methods: tuple[str, ...] = ("GET", "HEAD")


@dataclass(frozen=True)
class ModuleInput:
    target_url: str
    method: str
    status_code: int | None
    headers: dict[str, str]
    excerpt: str
    outcome: str


@dataclass(frozen=True)
class ModuleDetection:
    detected: bool | None
    confidence: int
    summary: str
    details: dict[str, Any]


@dataclass(frozen=True)
class ModuleVerification:
    verification_status: str
    summary: str


@dataclass(frozen=True)
class ModuleResult:
    module_id: str
    detection_status: str
    confidence: int
    verification_status: str
    validation_status: str
    summary: str
    details: dict[str, Any]
    spec: dict[str, Any]

    def model_dump(self) -> dict[str, Any]:
        data = asdict(self)
        return data


MODULE_SPECS: dict[str, ModuleSpec] = {
    "security_headers": ModuleSpec(
        "security_headers",
        "Security Headers",
        "Response lacks one or more common browser security headers.",
        "Stored HTTP response headers and final target URL.",
        "Headers may be added by a reverse proxy or not apply to API responses.",
        "Exact approved HTTPS/HTTP target URL only.",
        "One GET or HEAD request; redirects not followed.",
        1,
    ),
    "cors_misconfiguration": ModuleSpec(
        "cors_misconfiguration",
        "CORS Misconfiguration",
        "Access-Control-Allow-Origin is wildcard, null, or credentialed incorrectly.",
        "Stored Access-Control-Allow-Origin and Allow-Credentials headers.",
        "Public unauthenticated APIs may intentionally use wildcard CORS.",
        "Exact approved target URL only.",
        "One GET or HEAD request; no Origin override.",
        1,
    ),
    "information_disclosure": ModuleSpec(
        "information_disclosure",
        "Information Disclosure",
        "Version banner or debug/error signature appears in headers or body excerpt.",
        "Stored response headers and redacted bounded response excerpt.",
        "Version headers may be intentional; test fixtures may contain debug text.",
        "Exact approved target URL only.",
        "One GET or HEAD request; bounded excerpt.",
        1,
    ),
    "open_redirect": ModuleSpec(
        "open_redirect",
        "Open Redirect",
        "A redirect Location reflects the fixed benign canary URL or leaves scope.",
        "Stored 3xx status, Location header, and approved canary parameter request.",
        "Application may intentionally redirect to an approved external partner.",
        "Exact target URL plus one approved query parameter with fixed canary.",
        "At most two GET requests; redirects never followed.",
        2,
    ),
    "csrf_configuration": ModuleSpec(
        "csrf_configuration",
        "CSRF Configuration",
        "A POST form in HTML has no visible anti-CSRF token field.",
        "Stored redacted HTML excerpt with form markup.",
        "JavaScript-rendered forms and same-site APIs may not use hidden tokens.",
        "Exact approved target URL only; no POST sent.",
        "One GET request; no form submission.",
        1,
    ),
    "cookie_security": ModuleSpec(
        "cookie_security",
        "Cookie Security",
        "Set-Cookie lacks HttpOnly, Secure on HTTPS, or safe SameSite attributes.",
        "Sanitized Set-Cookie attributes with cookie values redacted.",
        "Some cookies are intentionally readable by JavaScript or shared across sites.",
        "Exact approved target URL only.",
        "One GET or HEAD request; cookie values never stored.",
        1,
    ),
    "tls_configuration": ModuleSpec(
        "tls_configuration",
        "TLS Configuration",
        "HTTPS response lacks HSTS or has max-age below 180 days.",
        "HTTPS target URL, Strict-Transport-Security header, status code.",
        "HSTS may be set by a parent domain or edge proxy.",
        "Exact approved HTTPS target URL only.",
        "One GET or HEAD request; no TLS handshake beyond normal fetch.",
        1,
    ),
    "reflected_xss_indicator": ModuleSpec(
        "reflected_xss_indicator",
        "Passive XSS Indicators",
        "Fixed benign canary appears unescaped in the redacted HTML excerpt.",
        "Stored response excerpt and fixed canary parameter request.",
        "Canary may be safely reflected as inert text without executable context.",
        "Exact target URL plus one approved query parameter with fixed canary.",
        "At most two GET requests; no script payload or browser execution.",
        2,
    ),
    "api_security_configuration": ModuleSpec(
        "api_security_configuration",
        "API Security Configuration",
        "JSON response lacks nosniff or no-store cache headers.",
        "Stored Content-Type, X-Content-Type-Options, Cache-Control headers.",
        "Public cacheable JSON APIs may intentionally omit no-store.",
        "Exact approved target URL only.",
        "One GET or HEAD request.",
        1,
    ),
    "authz_observation": ModuleSpec(
        "authz_observation",
        "Authentication and Authorization Observation",
        "Response returns 401/403 or a WWW-Authenticate challenge.",
        "Stored status code and WWW-Authenticate header.",
        "Protected endpoints may legitimately require authentication.",
        "Exact approved target URL only; no credentials or auth attempts.",
        "One GET or HEAD request; observation only.",
        1,
    ),
}


def _h(headers: dict[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def _missing_security_headers(inp: ModuleInput) -> list[str]:
    headers = _h(inp.headers)
    missing: list[str] = []
    if "content-security-policy" not in headers:
        missing.append("content-security-policy")
    if "x-content-type-options" not in headers:
        missing.append("x-content-type-options")
    csp = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        missing.append("x-frame-options")
    if "referrer-policy" not in headers:
        missing.append("referrer-policy")
    if "permissions-policy" not in headers:
        missing.append("permissions-policy")
    if inp.target_url.lower().startswith("https://") and "strict-transport-security" not in headers:
        missing.append("strict-transport-security")
    return missing


def _detect_security_headers(inp: ModuleInput) -> ModuleDetection:
    if inp.status_code is None:
        return ModuleDetection(None, 0, "No HTTP response was recorded.", {})
    missing = _missing_security_headers(inp)
    if not missing:
        return ModuleDetection(False, 0, "Common security headers are present.", {"missing": []})
    return ModuleDetection(
        True,
        35 + 5 * len(missing),
        f"Missing security header(s): {', '.join(missing)}.",
        {"missing": missing},
    )


def _verify_security_headers(inp: ModuleInput) -> ModuleVerification:
    if inp.status_code is None or not inp.headers:
        return ModuleVerification("inconclusive", "No stored headers to verify.")
    missing = _missing_security_headers(inp)
    if missing:
        return ModuleVerification("verified", f"Stored headers confirm missing: {', '.join(missing)}.")
    return ModuleVerification("failed", "Stored headers no longer show the finding.")


def _detect_cors(inp: ModuleInput) -> ModuleDetection:
    headers = _h(inp.headers)
    acao = headers.get("access-control-allow-origin", "").strip().lower()
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if not acao:
        return ModuleDetection(False, 0, "No CORS allow-origin header observed.", {})
    if acao in {"*", "null"} or (credentials and acao != "null"):
        reason = "wildcard_or_null_origin" if acao in {"*", "null"} else "credentialed_cross_origin"
        return ModuleDetection(True, 65, f"CORS misconfiguration indicator: {reason}.", {"acao": acao, "credentials": credentials})
    return ModuleDetection(False, 0, "CORS allow-origin is a specific origin.", {"acao": acao})


def _verify_cors(inp: ModuleInput) -> ModuleVerification:
    headers = _h(inp.headers)
    if "access-control-allow-origin" not in headers:
        return ModuleVerification("failed", "Stored response has no CORS allow-origin header.")
    acao = headers.get("access-control-allow-origin", "").strip().lower()
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if acao in {"*", "null"} or (credentials and acao != "null"):
        return ModuleVerification("verified", "Stored CORS headers confirm the indicator.")
    return ModuleVerification("failed", "Stored CORS headers are specific to one origin.")


def _detect_information_disclosure(inp: ModuleInput) -> ModuleDetection:
    headers = _h(inp.headers)
    findings: list[str] = []
    for name in ("server", "x-powered-by"):
        value = headers.get(name, "")
        if re.search(r"\d", value):
            findings.append(f"{name}:{value}")
    patterns = {
        "python_traceback": r"Traceback \(most recent call last\):",
        "sql_error": r"SQLSTATE\[|SQL syntax|PSQLException",
        "debug_warning": r"(?:Fatal error|Parse error|Warning):.*on line \d+",
    }
    for label, pattern in patterns.items():
        if re.search(pattern, inp.excerpt or ""):
            findings.append(label)
    if findings:
        return ModuleDetection(True, 60, f"Information disclosure indicator(s): {', '.join(findings)}.", {"findings": findings})
    return ModuleDetection(False, 0, "No version or debug indicator observed.", {})


def _verify_information_disclosure(inp: ModuleInput) -> ModuleVerification:
    if inp.status_code is None:
        return ModuleVerification("inconclusive", "No stored response metadata.")
    result = _detect_information_disclosure(inp)
    if result.detected:
        return ModuleVerification("verified", "Stored headers/excerpt confirm the disclosure indicator.")
    return ModuleVerification("failed", "Stored response no longer contains the indicator.")


def _detect_open_redirect(inp: ModuleInput) -> ModuleDetection:
    headers = _h(inp.headers)
    location = headers.get("location", "")
    if inp.status_code not in {301, 302, 303, 307, 308} or not location:
        return ModuleDetection(False, 0, "No redirect Location observed.", {})
    lowered = location.lower()
    if "example.invalid" in lowered or "nito-canary" in lowered or OPEN_REDIRECT_CANARY.lower() in lowered:
        return ModuleDetection(
            True,
            70,
            "Redirect Location reflects the fixed external canary URL.",
            {"status_code": inp.status_code, "location_host": urlsplit(location).hostname or "", "canary_request": REFLECT_XSS_CANARY in inp.target_url or "nito-canary" in inp.target_url},
        )
    return ModuleDetection(False, 0, "Redirect stays on a non-canary location.", {"location_host": urlsplit(location).hostname or ""})


def _verify_open_redirect(inp: ModuleInput) -> ModuleVerification:
    headers = _h(inp.headers)
    location = headers.get("location", "").lower()
    if inp.status_code not in {301, 302, 303, 307, 308}:
        return ModuleVerification("failed", "Stored status is not a redirect.")
    if not location:
        return ModuleVerification("inconclusive", "Stored response has no Location header.")
    if "example.invalid" in location or "nito-canary" in location or OPEN_REDIRECT_CANARY.lower() in location:
        return ModuleVerification("verified", "Stored redirect Location confirms the canary reflection.")
    return ModuleVerification("failed", "Stored Location does not contain the canary.")


def _detect_csrf(inp: ModuleInput) -> ModuleDetection:
    forms = re.findall(r"(?is)<form\b[^>]*method=[\"']?post[\"']?[^>]*>(.*?)</form>", inp.excerpt or "")
    if not forms:
        return ModuleDetection(False, 0, "No POST form in response excerpt.", {})
    risky = []
    for index, body in enumerate(forms):
        if not re.search(r"(?i)(csrf|authenticity_token|_token|xsrf)", body):
            risky.append(index)
    if risky:
        return ModuleDetection(True, 55, "POST form appears without a visible anti-CSRF token field.", {"post_forms": len(forms), "without_token": len(risky)})
    return ModuleDetection(False, 0, "POST forms contain token-like fields.", {"post_forms": len(forms)})


def _verify_csrf(inp: ModuleInput) -> ModuleVerification:
    if not (inp.excerpt or "").strip():
        return ModuleVerification("inconclusive", "Stored excerpt is empty.")
    result = _detect_csrf(inp)
    if result.detected:
        return ModuleVerification("verified", "Stored HTML excerpt confirms a POST form without token field.")
    return ModuleVerification("failed", "Stored HTML excerpt does not confirm the finding.")


def _detect_cookie_security(inp: ModuleInput) -> ModuleDetection:
    headers = _h(inp.headers)
    cookie = headers.get("set-cookie", "")
    if not cookie:
        return ModuleDetection(False, 0, "No Set-Cookie header observed.", {})
    issues: list[str] = []
    if "httponly" not in cookie.lower():
        issues.append("missing_httponly")
    if inp.target_url.lower().startswith("https://") and "secure" not in cookie.lower():
        issues.append("missing_secure")
    if "samesite=none" in cookie.lower() and "secure" not in cookie.lower():
        issues.append("samesite_none_without_secure")
    if issues:
        return ModuleDetection(True, 55, f"Cookie attribute indicator(s): {', '.join(issues)}.", {"issues": issues})
    return ModuleDetection(False, 0, "Cookie attributes include expected protections.", {})


def _verify_cookie_security(inp: ModuleInput) -> ModuleVerification:
    headers = _h(inp.headers)
    if "set-cookie" not in headers or not headers["set-cookie"]:
        return ModuleVerification("inconclusive", "Stored response has no Set-Cookie header.")
    result = _detect_cookie_security(inp)
    if result.detected:
        return ModuleVerification("verified", "Stored sanitized cookie attributes confirm the finding.")
    return ModuleVerification("failed", "Stored cookie attributes do not show the finding.")


def _detect_tls_configuration(inp: ModuleInput) -> ModuleDetection:
    if not inp.target_url.lower().startswith("https://"):
        return ModuleDetection(None, 0, "Target is not HTTPS; HSTS check is not applicable.", {})
    headers = _h(inp.headers)
    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        return ModuleDetection(True, 45, "HTTPS response has no HSTS header.", {"hsts": "missing"})
    found = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
    if found and int(found.group(1)) < 15552000:
        return ModuleDetection(True, 45, "HSTS max-age is below 180 days.", {"hsts_max_age": int(found.group(1))})
    return ModuleDetection(False, 0, "HSTS policy is present with sufficient max-age.", {})


def _verify_tls_configuration(inp: ModuleInput) -> ModuleVerification:
    if not inp.target_url.lower().startswith("https://"):
        return ModuleVerification("inconclusive", "Stored target is not HTTPS.")
    if inp.status_code is None:
        return ModuleVerification("inconclusive", "No stored HTTP response.")
    result = _detect_tls_configuration(inp)
    if result.detected:
        return ModuleVerification("verified", "Stored HTTPS response headers confirm HSTS weakness.")
    return ModuleVerification("failed", "Stored HTTPS response has adequate HSTS.")


def _detect_reflected_xss(inp: ModuleInput) -> ModuleDetection:
    if REFLECT_XSS_CANARY in inp.target_url and inp.status_code is not None:
        if REFLECT_XSS_CANARY in (inp.excerpt or ""):
            return ModuleDetection(True, 45, "Fixed benign canary appears in the response excerpt.", {"canary_present": True})
        return ModuleDetection(False, 0, "Fixed benign canary did not appear in the excerpt.", {"canary_present": False})
    return ModuleDetection(None, 0, "No approved canary request was recorded.", {})


def _verify_reflected_xss(inp: ModuleInput) -> ModuleVerification:
    if REFLECT_XSS_CANARY not in inp.target_url:
        return ModuleVerification("inconclusive", "No stored canary request.")
    if REFLECT_XSS_CANARY in (inp.excerpt or ""):
        return ModuleVerification("verified", "Stored excerpt confirms the fixed canary reflection.")
    return ModuleVerification("failed", "Stored excerpt does not contain the canary.")


def _detect_api_security(inp: ModuleInput) -> ModuleDetection:
    headers = _h(inp.headers)
    content_type = headers.get("content-type", "").lower()
    if "json" not in content_type:
        return ModuleDetection(None, 0, "Response is not JSON; API module not applicable.", {})
    issues = []
    if "x-content-type-options" not in headers:
        issues.append("missing_nosniff")
    if "cache-control" not in headers:
        issues.append("missing_cache_control")
    if issues:
        return ModuleDetection(True, 35, f"JSON API header indicator(s): {', '.join(issues)}.", {"issues": issues})
    return ModuleDetection(False, 0, "JSON API response has nosniff and cache headers.", {})


def _verify_api_security(inp: ModuleInput) -> ModuleVerification:
    headers = _h(inp.headers)
    if "json" not in headers.get("content-type", "").lower():
        return ModuleVerification("inconclusive", "Stored response is not JSON.")
    result = _detect_api_security(inp)
    if result.detected:
        return ModuleVerification("verified", "Stored JSON headers confirm the finding.")
    return ModuleVerification("failed", "Stored JSON headers do not show the finding.")


def _detect_authz(inp: ModuleInput) -> ModuleDetection:
    headers = _h(inp.headers)
    if inp.status_code in {401, 403} or "www-authenticate" in headers:
        return ModuleDetection(
            True,
            20,
            f"Authentication challenge observed (HTTP {inp.status_code}); observation only.",
            {"status_code": inp.status_code, "www_authenticate": "www-authenticate" in headers},
        )
    return ModuleDetection(False, 0, "No authentication challenge observed.", {})


def _verify_authz(inp: ModuleInput) -> ModuleVerification:
    headers = _h(inp.headers)
    if inp.status_code is None:
        return ModuleVerification("inconclusive", "No stored status code.")
    if inp.status_code in {401, 403} or "www-authenticate" in headers:
        return ModuleVerification("verified", "Stored status/headers confirm the authentication challenge observation.")
    return ModuleVerification("failed", "Stored response does not show an authentication challenge.")


_DETECTORS: dict[str, Callable[[ModuleInput], ModuleDetection]] = {
    "security_headers": _detect_security_headers,
    "cors_misconfiguration": _detect_cors,
    "information_disclosure": _detect_information_disclosure,
    "open_redirect": _detect_open_redirect,
    "csrf_configuration": _detect_csrf,
    "cookie_security": _detect_cookie_security,
    "tls_configuration": _detect_tls_configuration,
    "reflected_xss_indicator": _detect_reflected_xss,
    "api_security_configuration": _detect_api_security,
    "authz_observation": _detect_authz,
}
_VERIFIERS: dict[str, Callable[[ModuleInput], ModuleVerification]] = {
    "security_headers": _verify_security_headers,
    "cors_misconfiguration": _verify_cors,
    "information_disclosure": _verify_information_disclosure,
    "open_redirect": _verify_open_redirect,
    "csrf_configuration": _verify_csrf,
    "cookie_security": _verify_cookie_security,
    "tls_configuration": _verify_tls_configuration,
    "reflected_xss_indicator": _verify_reflected_xss,
    "api_security_configuration": _verify_api_security,
    "authz_observation": _verify_authz,
}


def list_modules() -> list[dict[str, Any]]:
    return [asdict(spec) for spec in MODULE_SPECS.values()]


def detect(category: str, inp: ModuleInput) -> ModuleDetection:
    detector = _DETECTORS.get(category)
    if detector is None:
        raise ValueError("Unsupported active testing category")
    return detector(inp)


def verify(category: str, inp: ModuleInput) -> ModuleVerification:
    verifier = _VERIFIERS.get(category)
    if verifier is None:
        raise ValueError("Unsupported active testing category")
    return verifier(inp)


def evaluate(category: str, inp: ModuleInput) -> ModuleResult:
    spec = MODULE_SPECS.get(category)
    if spec is None:
        raise ValueError("Unsupported active testing category")
    detection = detect(category, inp)
    if detection.detected is None:
        detection_status = "inconclusive"
        verification_status = "inconclusive"
        validation_status = "unverified"
    elif detection.detected is False:
        detection_status = "not_detected"
        verification_status = "not_applicable"
        validation_status = "not_detected"
    else:
        detection_status = "detected"
        verification = verify(category, inp)
        verification_status = verification.verification_status
        validation_status = (
            "verified" if verification_status == "verified" else "unverified"
        )
    return ModuleResult(
        module_id=category,
        detection_status=detection_status,
        confidence=detection.confidence,
        verification_status=verification_status,
        validation_status=validation_status,
        summary=detection.summary,
        details=detection.details,
        spec=asdict(spec),
    )
