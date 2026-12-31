"""Passive hypothesis rules for Stage 4 priorities 1-4.

Rules are pure functions over stored Investigation Memory observations.
They never contact a target and never claim confirmation: every match cites
the observation(s) it came from, and each title starts with "Possible".
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from app.services.passive_dns import MAX_DNS_SNAPSHOT_AGE_HOURS
from app.models.investigation import Observation


PASSIVE_RULE_PREFIXES: tuple[str, ...] = (
    "headers.",
    "tls.",
    "cors.",
    "secrets.",
    "debug:",
    "disclosure.",
    "dns.",
)

MIN_HSTS_MAX_AGE = 15552000

TAKEOVER_SERVICE_SUFFIXES: dict[str, str] = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "s3.amazonaws.com": "Amazon S3",
    "cloudfront.net": "Amazon CloudFront",
    "azurewebsites.net": "Azure App Service",
    "netlify.app": "Netlify",
    "pages.dev": "Cloudflare Pages",
    "web.app": "Firebase Hosting",
    "fly.dev": "Fly.io",
    "trafficmanager.net": "Azure Traffic Manager",
}

DEBUG_SIGNATURES: dict[str, re.Pattern[str]] = {
    "debug:python-traceback": re.compile(r"Traceback \(most recent call last\):"),
    "debug:java-stacktrace": re.compile(
        r"(?:Exception in thread|java\.[A-Za-z0-9_.]+Exception)"
    ),
    "debug:node-stacktrace": re.compile(r"\bat\s+\S+\s+\([^()\n]+:\d+:\d+\)"),
    "debug:php-error": re.compile(
        r"(?:Fatal error|Parse error|Warning): .{0,160} in .{0,160} on line \d+"
    ),
    "debug:sql-error": re.compile(
        r"SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|PSQLException"
    ),
    "debug:werkzeug": re.compile(r"Werkzeug Debugger"),
}

SECRET_RULE_LABELS: dict[str, str] = {
    "gitleaks:aws-access-token": "AWS access key id",
    "gitleaks:github-pat": "GitHub personal access token",
    "gitleaks:github-oauth": "GitHub OAuth token",
    "gitleaks:github-app-token": "GitHub App token",
    "gitleaks:github-fine-grained-pat": "GitHub fine-grained personal access token",
    "gitleaks:slack-access-token": "Slack access token",
    "gitleaks:stripe-access-token": "Stripe API key",
    "gitleaks:gcp-api-key": "Google API key",
    "gitleaks:private-key": "private key block",
}

DEBUG_RULE_LABELS: dict[str, str] = {
    "debug:python-traceback": "Python traceback",
    "debug:java-stacktrace": "Java stack trace",
    "debug:node-stacktrace": "Node.js stack trace",
    "debug:php-error": "PHP error message with path",
    "debug:sql-error": "SQL error message",
    "debug:werkzeug": "Werkzeug debugger page",
}


@dataclass(frozen=True)
class Citation:
    observation_id: str
    target: str
    location: str
    excerpt: str
    page_url: str | None = None


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    category: str
    title: str
    description: str
    rationale: str
    required_evidence: str
    confidence: int
    citations: tuple[Citation, ...] = field(default_factory=tuple)
    evidence_kind: str = "http_response"


def _page_url(data: dict[str, Any]) -> str | None:
    value = data.get("url")
    return value if isinstance(value, str) and value else None


def _headers(obs: Observation) -> dict[str, str] | None:
    data = obs.data
    if "response_headers" not in data:
        return None
    raw = data.get("response_headers")
    if not isinstance(raw, dict) or not raw:
        return None
    return {
        str(key).lower(): str(value)
        for key, value in raw.items()
        if isinstance(key, str) and isinstance(value, (str, int, float))
    }


def _page_citation(obs: Observation, location: str, excerpt: str) -> Citation:
    return Citation(
        observation_id=obs.observation_id,
        target=obs.target,
        location=location,
        excerpt=excerpt[:240],
        page_url=_page_url(obs.data),
    )


def _parse_iso_datetime(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _header_rules(obs: Observation) -> list[RuleMatch]:
    headers = _headers(obs)
    if headers is None:
        return []
    data = obs.data
    url = str(data.get("url") or "")
    is_https = url.lower().startswith("https://")
    matches: list[RuleMatch] = []

    def add(
        rule_id: str,
        title: str,
        description: str,
        rationale: str,
        required_evidence: str,
        confidence: int,
        location: str,
        excerpt: str,
        category: str = "configuration",
    ) -> None:
        matches.append(
            RuleMatch(
                rule_id=rule_id,
                category=category,
                title=f"Possible {title} at {url}"[:200],
                description=description[:2000],
                rationale=rationale[:2000],
                required_evidence=required_evidence[:1000],
                confidence=confidence,
                citations=(_page_citation(obs, location, excerpt),),
                evidence_kind="http_response",
            )
        )

    csp = headers.get("content-security-policy")
    if csp is None:
        add(
            "headers.missing_csp",
            "missing Content-Security-Policy header",
            f"Response for {url} has no content-security-policy header.",
            "The observed header snapshot does not include a Content-Security-Policy header.",
            "Check the response headers and confirm whether a CSP is sent.",
            20,
            "header:content-security-policy",
            "content-security-policy header absent from response header snapshot",
        )
    else:
        lowered_csp = csp.lower()
        weak_markers = [
            marker
            for marker in ("'unsafe-inline'", "'unsafe-eval'")
            if marker in lowered_csp
        ]
        if "*" in csp:
            weak_markers.append("wildcard source *")
        if weak_markers:
            add(
                "headers.weak_csp",
                "weak Content-Security-Policy header",
                f"Response for {url} sends a CSP with weak directives: {', '.join(weak_markers)}.",
                "The observed CSP allows unsafe sources that reduce script/style protection.",
                "Review the CSP value and confirm whether weak directives are required.",
                20,
                "header:content-security-policy",
                f"content-security-policy: {csp}",
            )

    if is_https and "strict-transport-security" not in headers:
        add(
            "headers.missing_hsts",
            "missing Strict-Transport-Security header",
            f"HTTPS response for {url} has no Strict-Transport-Security header.",
            "The observed header snapshot does not include HSTS on an HTTPS URL.",
            "Check the HTTPS response headers and confirm whether HSTS is sent.",
            25,
            "header:strict-transport-security",
            "strict-transport-security header absent from HTTPS response header snapshot",
        )
    elif is_https:
        hsts = headers.get("strict-transport-security", "")
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        max_age = int(match.group(1)) if match else None
        if max_age is None or max_age < MIN_HSTS_MAX_AGE:
            add(
                "headers.weak_hsts",
                "weak Strict-Transport-Security header",
                f"HTTPS response for {url} has a short or missing HSTS max-age.",
                "The observed HSTS max-age is below the recommended 15552000 seconds (180 days).",
                "Review the HSTS max-age value and confirm the intended policy.",
                15,
                "header:strict-transport-security",
                f"strict-transport-security: {hsts or '(no max-age)'}",
            )

    xfo = headers.get("x-frame-options")
    csp_frame_ancestors = csp is not None and "frame-ancestors" in csp.lower()
    if xfo is None and not csp_frame_ancestors:
        add(
            "headers.missing_xfo",
            "missing X-Frame-Options header",
            f"Response for {url} has no X-Frame-Options header and no CSP frame-ancestors directive.",
            "The observed header snapshot has no framing protection header.",
            "Check the response headers and confirm clickjacking protection.",
            20,
            "header:x-frame-options",
            "x-frame-options header absent and no CSP frame-ancestors directive",
        )

    for header, rule_id, confidence, label in (
        ("x-content-type-options", "headers.missing_xcto", 15, "X-Content-Type-Options"),
        ("referrer-policy", "headers.missing_referrer_policy", 10, "Referrer-Policy"),
        ("permissions-policy", "headers.missing_permissions_policy", 5, "Permissions-Policy"),
    ):
        if header not in headers:
            add(
                rule_id,
                f"missing {label} header",
                f"Response for {url} has no {label} header.",
                f"The observed header snapshot does not include {label}.",
                f"Check the response headers and confirm whether {label} is sent.",
                confidence,
                f"header:{header}",
                f"{header} header absent from response header snapshot",
            )

    for header in ("server", "x-powered-by"):
        value = headers.get(header)
        if value and re.search(r"\d", value):
            add(
                "disclosure.version_header",
                f"version information in {header} header",
                f"Response for {url} includes version-like content in the {header} header.",
                f"The observed {header} header value may disclose server or framework version details.",
                "Check whether the header exposes version information that should be removed.",
                10,
                f"header:{header}",
                f"{header}: {value}",
                category="information_disclosure",
            )

    return matches


def _tls_rules(obs: Observation) -> list[RuleMatch]:
    tls = obs.data.get("tls")
    if not isinstance(tls, dict) or not tls:
        return []
    url = str(obs.data.get("url") or "")
    matches: list[RuleMatch] = []
    protocol = str(tls.get("protocol") or "")
    normalized = protocol.lower().replace("_", "").replace(" ", "")
    if normalized and re.search(r"tlsv?1\.[01]\b", normalized):
        matches.append(
            RuleMatch(
                rule_id="tls.weak_protocol",
                category="configuration",
                title=f"Possible weak TLS protocol at {url}"[:200],
                description=f"Observed TLS protocol for {url} is {protocol}.",
                rationale="TLS 1.0 and TLS 1.1 are deprecated protocols.",
                required_evidence="Review the live TLS configuration and confirm the negotiated protocol.",
                confidence=30,
                citations=(
                    _page_citation(obs, "tls:protocol", f"tls protocol: {protocol}"),
                ),
                evidence_kind="http_response",
            )
        )
    not_after = tls.get("not_after")
    if isinstance(not_after, str):
        expires = _parse_iso_datetime(not_after)
        if expires is not None and expires <= datetime.now(timezone.utc):
            matches.append(
                RuleMatch(
                    rule_id="tls.expired_certificate",
                    category="configuration",
                    title=f"Possible expired TLS certificate at {url}"[:200],
                    description=f"Observed TLS certificate for {url} expired at {not_after}.",
                    rationale="The stored certificate snapshot shows an expiry time in the past.",
                    required_evidence="Check the current TLS certificate validity dates.",
                    confidence=30,
                    citations=(
                        _page_citation(
                            obs, "tls:not_after", f"tls not_after: {not_after}"
                        ),
                    ),
                    evidence_kind="http_response",
                )
            )
    return matches


def _cors_rules(obs: Observation) -> list[RuleMatch]:
    headers = _headers(obs)
    if headers is None:
        return []
    acao = headers.get("access-control-allow-origin")
    if acao is None:
        return []
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower()
    credentials = acac == "true"
    request_origin = obs.data.get("request_origin")
    request_origin = (
        str(request_origin).strip().lower()
        if isinstance(request_origin, str) and request_origin.strip()
        else None
    )
    url = str(obs.data.get("url") or "")
    lowered = acao.strip().lower()
    matches: list[RuleMatch] = []

    def add(
        rule_id: str,
        title: str,
        description: str,
        rationale: str,
        confidence: int,
        location: str,
        excerpt: str,
    ) -> None:
        matches.append(
            RuleMatch(
                rule_id=rule_id,
                category="configuration",
                title=f"Possible {title} at {url}"[:200],
                description=description[:2000],
                rationale=rationale[:2000],
                required_evidence=(
                    "Confirm the Access-Control-Allow-Origin and "
                    "Access-Control-Allow-Credentials response values."
                ),
                confidence=confidence,
                citations=(_page_citation(obs, location, excerpt),),
                evidence_kind="http_response",
            )
        )

    if lowered == "*" and credentials:
        add(
            "cors.wildcard_with_credentials",
            "overly permissive CORS policy with credentials",
            f"Response for {url} sends ACAO '*' together with ACAC 'true'.",
            "Wildcard origin combined with credentials is a highly permissive CORS configuration.",
            45,
            "header:access-control-allow-origin",
            "access-control-allow-origin: * ; access-control-allow-credentials: true",
        )
    elif lowered == "*":
        add(
            "cors.wildcard_origin",
            "wildcard CORS origin",
            f"Response for {url} sends Access-Control-Allow-Origin: *.",
            "Any origin can read responses from this endpoint when no credentials are used.",
            25,
            "header:access-control-allow-origin",
            "access-control-allow-origin: *",
        )
    elif lowered == "null":
        add(
            "cors.null_origin",
            "CORS policy allowing the null origin",
            f"Response for {url} sends Access-Control-Allow-Origin: null.",
            "The null origin can be sent by sandboxed frames and local files.",
            35,
            "header:access-control-allow-origin",
            "access-control-allow-origin: null",
        )
    elif request_origin is not None and lowered == request_origin:
        add(
            "cors.reflected_origin",
            "reflected CORS origin",
            f"Response for {url} echoes the recorded request Origin '{acao}' in ACAO"
            + (" with credentials enabled." if credentials else "."),
            "The stored response ACAO matches the recorded request Origin value.",
            45 if credentials else 40,
            "header:access-control-allow-origin",
            f"access-control-allow-origin: {acao} ; request_origin: {request_origin}",
        )
    elif credentials:
        add(
            "cors.credentialed_origin",
            "credentialed CORS policy for a specific origin",
            f"Response for {url} allows credentials for origin '{acao}'.",
            "Credentialed CORS is not always wrong, but the allowed origin should be reviewed.",
            20,
            "header:access-control-allow-origin",
            f"access-control-allow-origin: {acao} ; access-control-allow-credentials: true",
        )
    return matches


def _content_rules(obs: Observation) -> list[RuleMatch]:
    findings = obs.data.get("content_findings")
    if not isinstance(findings, list):
        return []
    url = str(obs.data.get("url") or "")
    matches: list[RuleMatch] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings[:40]:
        if not isinstance(finding, dict):
            continue
        pattern_id = str(finding.get("pattern_id") or "")
        category = str(finding.get("category") or "")
        location = str(finding.get("location") or "body")
        excerpt = str(finding.get("redacted_excerpt") or "")[:240]
        if not pattern_id or not excerpt:
            continue
        key = (pattern_id, location)
        if key in seen:
            continue
        seen.add(key)
        if category == "secret":
            label = SECRET_RULE_LABELS.get(pattern_id, "sensitive credential pattern")
            matches.append(
                RuleMatch(
                    rule_id=f"secrets.{pattern_id}",
                    category="information_disclosure",
                    title=f"Possible exposed secret ({label}) at {url}"[:200],
                    description=(
                        f"Page content at {url} matches the {label} pattern at {location}. "
                        "The matched value is redacted in stored evidence."
                    ),
                    rationale=(
                        "A passive pattern match found credential-like material in page content "
                        "or response headers; no payload was sent."
                    ),
                    required_evidence="Confirm with the owner whether the exposed value is live and should be rotated.",
                    confidence=30,
                    citations=(_page_citation(obs, location, excerpt),),
                    evidence_kind="http_response",
                )
            )
        elif category == "debug":
            label = DEBUG_RULE_LABELS.get(pattern_id, "debug information")
            matches.append(
                RuleMatch(
                    rule_id=pattern_id,
                    category="information_disclosure",
                    title=f"Possible debug information disclosure ({label}) at {url}"[:200],
                    description=(
                        f"Page content at {url} contains a {label} marker at {location}."
                    ),
                    rationale=(
                        "A passive pattern match found debug output in page content; "
                        "the excerpt is stored redacted and bounded."
                    ),
                    required_evidence="Review the page and confirm whether debug output is reachable in production.",
                    confidence=20,
                    citations=(_page_citation(obs, location, excerpt),),
                    evidence_kind="http_response",
                )
            )
    return matches


def _dns_rules(obs: Observation) -> list[RuleMatch]:
    if obs.kind != "dns_asset":
        return []
    data = obs.data
    host = str(data.get("host") or obs.target)
    chain = data.get("cname_chain")
    if not isinstance(chain, list):
        return []
    targets = [
        str(item).strip().rstrip(".").lower()
        for item in chain
        if isinstance(item, str) and item.strip()
    ]
    if not targets:
        return []
    final = targets[-1]
    service: tuple[str, str] | None = None
    for suffix, label in TAKEOVER_SERVICE_SUFFIXES.items():
        if final.endswith("." + suffix) and final != suffix:
            service = (suffix, label)
            break
    if service is None:
        return []
    resolution = data.get("resolution") if isinstance(data.get("resolution"), dict) else {}
    status = str(resolution.get("status") or "").lower()
    if status not in {"nxdomain", "no_addresses"}:
        return []
    addresses = resolution.get("addresses")
    address_list = addresses if isinstance(addresses, list) else []
    if address_list:
        return []
    checked_at = resolution.get("checked_at")
    if isinstance(checked_at, str) and checked_at.strip():
        try:
            observed_at = datetime.fromisoformat(
                checked_at.strip().replace("Z", "+00:00")
            )
        except ValueError:
            return []
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=timezone.utc)
        age = datetime.now(timezone.utc) - observed_at
        if age.total_seconds() > MAX_DNS_SNAPSHOT_AGE_HOURS * 3600:
            return []
    chain_text = " -> ".join(targets)
    excerpt = f"cname_chain: {chain_text} ; resolution_status: {status or 'no_addresses'}"
    return [
        RuleMatch(
            rule_id="dns.dangling_cname",
            category="configuration",
            title=f"Possible dangling CNAME takeover at {host}"[:200],
            description=(
                f"Host {host} has a CNAME chain ending at {final} "
                f"({service[1]}), and the passive DNS status is "
                f"{status or 'no_addresses'} with no addresses."
            ),
            rationale=(
                "A CNAME points to a service suffix often used for takeover targets "
                "and the passive DNS result shows no address. No request was sent to "
                "the CNAME target."
            ),
            required_evidence=(
                "Confirm with the DNS owner that the CNAME is stale and that the "
                "provider service name is unclaimed; do not fetch out-of-scope targets."
            ),
            confidence=35,
            citations=(
                Citation(
                    observation_id=obs.observation_id,
                    target=obs.target,
                    location="dns:cname_chain",
                    excerpt=excerpt[:240],
                    page_url=None,
                ),
            ),
            evidence_kind="configuration_snapshot",
        )
    ]


def evaluate_observation(obs: Observation) -> list[RuleMatch]:
    """Return all passive priority 1-4 rule matches for one observation."""
    matches: list[RuleMatch] = []
    if obs.kind == "page":
        matches.extend(_header_rules(obs))
        matches.extend(_tls_rules(obs))
        matches.extend(_cors_rules(obs))
        matches.extend(_content_rules(obs))
    elif obs.kind == "dns_asset":
        matches.extend(_dns_rules(obs))
    return [match for match in matches if match.citations]
