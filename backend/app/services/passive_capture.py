"""Passive capture helpers for Stage 4 hypotheses.

Bounded, redacted snapshots of response metadata and passive regex findings.
Raw secret values are never stored: matched spans are replaced with a
``[REDACTED:<pattern_id>]`` marker and only safe facts (prefix, length,
redacted excerpt, location) are kept.

Secret pattern formats are adapted from the default gitleaks ruleset
(https://github.com/gitleaks/gitleaks, MIT license, config/gitleaks.toml):
aws-access-token, github-pat, github-oauth, github-app-token,
github-fine-grained-pat, slack-access-token, stripe-access-token,
gcp-api-key, private-key. Debug signatures are common framework/runtime
error markers.
"""

import re
from typing import Any
from urllib.parse import urlsplit

MAX_HEADER_VALUE = 1000
MAX_HEADER_COUNT = 40
MAX_FINDINGS = 40
MAX_EXCERPT = 240
MAX_TLS_FIELD = 200

# Only these response headers are kept. Set-Cookie, Authorization and all
# other headers are dropped before anything reaches memory.
SNAPSHOT_HEADER_ALLOWLIST = frozenset(
    {
        "content-type",
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "cross-origin-embedder-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "via",
        "x-generator",
    }
)

# (gitleaks rule id, regex, minimum match length)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "gitleaks:aws-access-token",
        re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"),
        20,
    ),
    ("gitleaks:github-pat", re.compile(r"ghp_[0-9a-zA-Z]{36}"), 40),
    ("gitleaks:github-oauth", re.compile(r"gho_[0-9a-zA-Z]{36}"), 40),
    (
        "gitleaks:github-app-token",
        re.compile(r"(?:ghu|ghs)_[0-9a-zA-Z]{36}"),
        40,
    ),
    (
        "gitleaks:github-fine-grained-pat",
        re.compile(r"github_pat_[0-9a-zA-Z_]{82}"),
        93,
    ),
    (
        "gitleaks:slack-access-token",
        re.compile(r"xox[baprs]-[0-9a-zA-Z-]{10,48}"),
        15,
    ),
    (
        "gitleaks:stripe-access-token",
        re.compile(r"(?i)(?:sk|pk)_(?:test|live)_[0-9a-z]{10,32}"),
        18,
    ),
    ("gitleaks:gcp-api-key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), 39),
    (
        "gitleaks:private-key",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
        25,
    ),
)

DEBUG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("debug:python-traceback", re.compile(r"Traceback \(most recent call last\):")),
    (
        "debug:java-stacktrace",
        re.compile(r"(?:Exception in thread|java\.[A-Za-z0-9_.]+Exception)"),
    ),
    ("debug:node-stacktrace", re.compile(r"\bat\s+\S+\s+\([^()\n]+:\d+:\d+\)")),
    (
        "debug:php-error",
        re.compile(
            r"(?:Fatal error|Parse error|Warning): .{0,160} in .{0,160} on line \d+"
        ),
    ),
    (
        "debug:sql-error",
        re.compile(
            r"SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|PSQLException"
        ),
    ),
    ("debug:werkzeug", re.compile(r"Werkzeug Debugger")),
)

SECRET_PREFIXES: dict[str, tuple[str, ...]] = {
    "gitleaks:aws-access-token": ("A3T", "AKIA", "ASIA", "ABIA", "ACCA"),
    "gitleaks:github-pat": ("ghp_",),
    "gitleaks:github-oauth": ("gho_",),
    "gitleaks:github-app-token": ("ghu_", "ghs_"),
    "gitleaks:github-fine-grained-pat": ("gith",),
    "gitleaks:slack-access-token": ("xoxb", "xoxa", "xoxp", "xoxr", "xoxs"),
    "gitleaks:stripe-access-token": ("sk_t", "sk_l", "pk_t", "pk_l", "SK_T", "SK_L", "PK_T", "PK_L"),
    "gitleaks:gcp-api-key": ("AIza",),
    "gitleaks:private-key": ("----",),
}


def _redact_secret_values(text: str) -> str:
    masked = text
    for pattern_id, pattern, _minimum in SECRET_PATTERNS:
        masked = pattern.sub(f"[REDACTED:{pattern_id}]", masked)
    return masked


def build_header_snapshot(headers: dict[str, Any] | None) -> dict[str, str]:
    """Keep only allowlisted response headers, bounded and redacted."""
    snapshot: dict[str, str] = {}
    if not isinstance(headers, dict):
        return snapshot
    for raw_name, raw_value in headers.items():
        if len(snapshot) >= MAX_HEADER_COUNT:
            break
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            continue
        name = raw_name.strip().lower()
        if name not in SNAPSHOT_HEADER_ALLOWLIST:
            continue
        value = " ".join(raw_value.strip().split())[:MAX_HEADER_VALUE]
        snapshot[name] = _redact_secret_values(value)
    return snapshot


def normalize_request_origin(value: str | None) -> str | None:
    """Return a bounded http(s) origin without credentials, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname.lower()
    netloc = f"{host}:{port}" if port not in {None, 80, 443} else host
    origin = f"{parts.scheme.lower()}://{netloc}"
    return origin[:200]


def build_tls_snapshot(tls: dict[str, Any] | None) -> dict[str, str] | None:
    """Keep a small set of TLS facts when a fetcher reports them."""
    if not isinstance(tls, dict):
        return None
    snapshot: dict[str, str] = {}
    for key in (
        "protocol",
        "cipher",
        "issuer",
        "subject",
        "not_before",
        "not_after",
    ):
        value = tls.get(key)
        if isinstance(value, str) and value.strip():
            snapshot[key] = _redact_secret_values(
                " ".join(value.strip().split())[:MAX_TLS_FIELD]
            )
    return snapshot or None


def _line_excerpt(text: str, position: int) -> str:
    line_start = text.rfind("\n", 0, position) + 1
    line_end = text.find("\n", position)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end].strip()
    if len(line) > MAX_EXCERPT:
        offset = max(0, position - line_start)
        start = max(0, offset - MAX_EXCERPT // 2)
        line = line[start : start + MAX_EXCERPT]
    return line


def _scan_text(
    text: str,
    *,
    location_prefix: str = "body",
    line_numbers: bool = True,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    spans: list[tuple[int, int, str, int]] = []
    for pattern_id, pattern, minimum in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span()
            spans.append((start, end, pattern_id, end - start))
    spans.sort()
    masked_parts: list[str] = []
    cursor = 0
    for start, end, pattern_id, length in spans:
        masked_parts.append(text[cursor:start])
        masked_parts.append(f"[REDACTED:{pattern_id}]")
        cursor = end
    masked_parts.append(text[cursor:])
    masked_text = "".join(masked_parts)
    masked_lines = masked_text.split("\n")

    def masked_line(line_number: int) -> str:
        if 1 <= line_number <= len(masked_lines):
            return masked_lines[line_number - 1].strip()[:MAX_EXCERPT]
        return ""

    seen: set[tuple[str, str, str]] = set()
    for start, _end, pattern_id, length in spans:
        line = text.count("\n", 0, start) + 1
        location = f"{location_prefix}:line:{line}" if line_numbers else location_prefix
        excerpt = masked_line(line)
        key = (pattern_id, location, excerpt)
        if key in seen:
            continue
        seen.add(key)
        raw_match = pattern_id
        prefix = ""
        for prefix_pattern, pattern, _minimum in SECRET_PATTERNS:
            if prefix_pattern == raw_match:
                raw_value = text[start : start + length]
                prefix = raw_value[:4]
                break
        findings.append(
            {
                "pattern_id": pattern_id,
                "category": "secret",
                "location": location,
                "redacted_excerpt": excerpt,
                "match_length": length,
                "prefix": prefix,
            }
        )
        if len(findings) >= MAX_FINDINGS:
            return findings

    for pattern_id, pattern in DEBUG_PATTERNS:
        for match in pattern.finditer(masked_text):
            line = text.count("\n", 0, match.start()) + 1
            location = f"{location_prefix}:line:{line}" if line_numbers else location_prefix
            excerpt = masked_line(line)
            key = (pattern_id, location, excerpt)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "pattern_id": pattern_id,
                    "category": "debug",
                    "location": location,
                    "redacted_excerpt": excerpt,
                    "match_length": len(match.group(0)),
                    "prefix": "",
                }
            )
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


def scan_page_content(
    text: str,
    response_headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Return masked secret/debug findings. Never returns raw match values."""
    findings: list[dict[str, Any]] = []
    if isinstance(text, str) and text:
        findings.extend(_scan_text(text[:200000]))
    headers = response_headers if isinstance(response_headers, dict) else {}
    for name, value in list(headers.items())[:MAX_HEADER_COUNT]:
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        header_findings = _scan_text(
            value, location_prefix=f"header:{name.lower()}", line_numbers=False
        )
        for finding in header_findings:
            finding["location"] = f"header:{name.lower()}"
        findings.extend(header_findings)
        if len(findings) >= MAX_FINDINGS:
            break
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        key = (
            str(finding.get("pattern_id")),
            str(finding.get("location")),
            str(finding.get("redacted_excerpt")),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
        if len(unique) >= MAX_FINDINGS:
            break
    return unique
