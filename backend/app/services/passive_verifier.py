"""Independent stored-evidence verifier for Stage 4 passive hypotheses.

The verifier does not call the rule generator. It reads each cited
observation from Investigation Memory, checks session ownership, and
re-evaluates the condition with its own predicates. It never contacts a
target and never uses the phrase "confirmed vulnerability".
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.models.investigation import HypothesisDetail, Observation
from app.services.investigation_memory import (
    InvestigationMemory,
    investigation_memory,
)
from app.services.passive_dns import MAX_DNS_SNAPSHOT_AGE_HOURS
from app.services.passive_rules import PASSIVE_RULE_PREFIXES


METHOD = "independent_stored_evidence_recheck"
VERIFIER_NAME = "passive-verifier"
MIN_HSTS_MAX_AGE = 15552000

VERIFIER_TAKEOVER_SUFFIXES = frozenset(
    {
        "github.io",
        "herokuapp.com",
        "s3.amazonaws.com",
        "cloudfront.net",
        "azurewebsites.net",
        "netlify.app",
        "pages.dev",
        "web.app",
        "fly.dev",
        "trafficmanager.net",
    }
)

VERIFIER_DEBUG_PATTERNS: dict[str, re.Pattern[str]] = {
    "debug:python-traceback": re.compile(r"Traceback \(most recent call last\):"),
    "debug:java-stacktrace": re.compile(r"Exception in thread|java\.[\w.]+Exception"),
    "debug:node-stacktrace": re.compile(r"\bat\s+\S+\s+\([^()\n]+:\d+:\d+\)"),
    "debug:php-error": re.compile(r"(?:Fatal error|Parse error|Warning):.*on line \d+"),
    "debug:sql-error": re.compile(r"SQLSTATE\[|SQL syntax|PSQLException"),
    "debug:werkzeug": re.compile(r"Werkzeug Debugger"),
}

VERIFIER_SECRET_MIN_LENGTH: dict[str, int] = {
    "gitleaks:aws-access-token": 20,
    "gitleaks:github-pat": 40,
    "gitleaks:github-oauth": 40,
    "gitleaks:github-app-token": 40,
    "gitleaks:github-fine-grained-pat": 93,
    "gitleaks:slack-access-token": 15,
    "gitleaks:stripe-access-token": 18,
    "gitleaks:gcp-api-key": 39,
    "gitleaks:private-key": 25,
}

VERIFIER_SECRET_PREFIXES: dict[str, tuple[str, ...]] = {
    "gitleaks:aws-access-token": ("A3T", "AKIA", "ASIA", "ABIA", "ACCA"),
    "gitleaks:github-pat": ("ghp_",),
    "gitleaks:github-oauth": ("gho_",),
    "gitleaks:github-app-token": ("ghu_", "ghs_"),
    "gitleaks:github-fine-grained-pat": ("gith",),
    "gitleaks:slack-access-token": ("xoxb", "xoxa", "xoxp", "xoxr", "xoxs"),
    "gitleaks:stripe-access-token": (
        "sk_t",
        "sk_l",
        "pk_t",
        "pk_l",
        "SK_T",
        "SK_L",
        "PK_T",
        "PK_L",
    ),
    "gitleaks:gcp-api-key": ("AIza",),
    "gitleaks:private-key": ("----",),
}


@dataclass(frozen=True)
class VerificationOutcome:
    verdict: str
    summary: str
    method: str
    checked_observation_ids: tuple[str, ...]
    evidence_digest: str


def _headers(obs: Observation) -> dict[str, str] | None:
    if "response_headers" not in obs.data:
        return None
    raw = obs.data.get("response_headers")
    if not isinstance(raw, dict) or not raw:
        return None
    return {
        str(key).lower(): str(value)
        for key, value in raw.items()
        if isinstance(key, str) and isinstance(value, (str, int, float))
    }


def _parse_dt(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _check_headers(rule_id: str, obs: Observation) -> bool | None:
    headers = _headers(obs)
    if headers is None:
        return None
    url = str(obs.data.get("url") or "")
    https = url.lower().startswith("https://")
    csp = headers.get("content-security-policy")
    if rule_id == "headers.missing_csp":
        return csp is None
    if rule_id == "headers.weak_csp":
        if csp is None:
            return False
        lowered = csp.lower()
        return (
            "'unsafe-inline'" in lowered
            or "'unsafe-eval'" in lowered
            or "*" in csp
        )
    if rule_id == "headers.missing_hsts":
        return https and "strict-transport-security" not in headers
    if rule_id == "headers.weak_hsts":
        if not https:
            return False
        hsts = headers.get("strict-transport-security")
        if hsts is None:
            return False
        found = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if found is None:
            return True
        return int(found.group(1)) < MIN_HSTS_MAX_AGE
    if rule_id == "headers.missing_xfo":
        if "x-frame-options" in headers:
            return False
        return not (csp is not None and "frame-ancestors" in csp.lower())
    if rule_id == "headers.missing_xcto":
        return "x-content-type-options" not in headers
    if rule_id == "headers.missing_referrer_policy":
        return "referrer-policy" not in headers
    if rule_id == "headers.missing_permissions_policy":
        return "permissions-policy" not in headers
    if rule_id == "disclosure.version_header":
        for header in ("server", "x-powered-by"):
            value = headers.get(header)
            if value and re.search(r"\d", value):
                return True
        return False
    return None


def _check_tls(rule_id: str, obs: Observation) -> bool | None:
    tls = obs.data.get("tls")
    if not isinstance(tls, dict) or not tls:
        return None
    if rule_id == "tls.weak_protocol":
        protocol = str(tls.get("protocol") or "")
        normalized = protocol.lower().replace("_", "").replace(" ", "")
        return bool(re.search(r"tlsv?1\.[01]\b", normalized))
    if rule_id == "tls.expired_certificate":
        expires = _parse_dt(tls.get("not_after"))
        if expires is None:
            return None
        return expires <= datetime.now(timezone.utc)
    return None


def _check_cors(rule_id: str, obs: Observation) -> bool | None:
    headers = _headers(obs)
    if headers is None:
        return None
    acao = headers.get("access-control-allow-origin")
    if acao is None:
        return False
    acao_lower = acao.strip().lower()
    credentials = (
        headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    )
    request_origin = obs.data.get("request_origin")
    request_origin = (
        str(request_origin).strip().lower()
        if isinstance(request_origin, str) and request_origin.strip()
        else None
    )
    if rule_id == "cors.wildcard_with_credentials":
        return acao_lower == "*" and credentials
    if rule_id == "cors.wildcard_origin":
        return acao_lower == "*" and not credentials
    if rule_id == "cors.null_origin":
        return acao_lower == "null"
    if rule_id == "cors.reflected_origin":
        return (
            request_origin is not None
            and acao_lower != "*"
            and acao_lower == request_origin
        )
    if rule_id == "cors.credentialed_origin":
        return (
            credentials
            and acao_lower not in {"*", "null"}
            and not (request_origin is not None and acao_lower == request_origin)
        )
    return None


def _check_content(
    rule_id: str, obs: Observation, location: str, excerpt: str
) -> bool | None:
    findings = obs.data.get("content_findings")
    if not isinstance(findings, list):
        return False
    if rule_id.startswith("secrets."):
        pattern_id = rule_id[len("secrets.") :]
        minimum = VERIFIER_SECRET_MIN_LENGTH.get(pattern_id)
        prefixes = VERIFIER_SECRET_PREFIXES.get(pattern_id)
        if minimum is None or prefixes is None:
            return None
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if str(finding.get("pattern_id")) != pattern_id:
                continue
            if location and str(finding.get("location")) != location:
                continue
            try:
                length = int(finding.get("match_length") or 0)
            except (TypeError, ValueError):
                continue
            prefix = str(finding.get("prefix") or "")
            if length >= minimum and prefix in prefixes:
                return True
        return False
    if rule_id.startswith("debug:"):
        pattern = VERIFIER_DEBUG_PATTERNS.get(rule_id)
        finding_match = False
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if str(finding.get("pattern_id")) != rule_id:
                continue
            if location and str(finding.get("location")) != location:
                continue
            finding_match = True
            break
        if not finding_match:
            return False
        if pattern is None:
            return None
        candidate = excerpt
        if not candidate:
            for finding in findings:
                if (
                    isinstance(finding, dict)
                    and str(finding.get("pattern_id")) == rule_id
                ):
                    candidate = str(finding.get("redacted_excerpt") or "")
                    break
        return bool(pattern.search(candidate))
    return None


def _check_dns(rule_id: str, obs: Observation) -> bool | None:
    if rule_id != "dns.dangling_cname":
        return None
    if obs.kind != "dns_asset":
        return False
    chain = obs.data.get("cname_chain")
    if not isinstance(chain, list):
        return False
    targets = [
        str(item).strip().rstrip(".").lower()
        for item in chain
        if isinstance(item, str) and item.strip()
    ]
    if not targets:
        return False
    final = targets[-1]
    if not any(
        final != suffix and final.endswith("." + suffix)
        for suffix in VERIFIER_TAKEOVER_SUFFIXES
    ):
        return False
    resolution = obs.data.get("resolution") if isinstance(obs.data.get("resolution"), dict) else {}
    status = str(resolution.get("status") or "").lower()
    if status not in {"nxdomain", "no_addresses"}:
        return False
    addresses = resolution.get("addresses")
    address_list = addresses if isinstance(addresses, list) else []
    if address_list:
        return False
    checked_at = resolution.get("checked_at")
    if isinstance(checked_at, str) and checked_at.strip():
        try:
            observed_at = datetime.fromisoformat(
                checked_at.strip().replace("Z", "+00:00")
            )
        except ValueError:
            return False
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=timezone.utc)
        age = datetime.now(timezone.utc) - observed_at
        if age.total_seconds() > MAX_DNS_SNAPSHOT_AGE_HOURS * 3600:
            return False
    return True


def _check_rule(
    rule_id: str, obs: Observation, location: str, excerpt: str
) -> bool | None:
    if rule_id.startswith("headers.") or rule_id.startswith("disclosure."):
        return _check_headers(rule_id, obs)
    if rule_id.startswith("tls."):
        return _check_tls(rule_id, obs)
    if rule_id.startswith("cors."):
        return _check_cors(rule_id, obs)
    if rule_id.startswith("secrets.") or rule_id.startswith("debug:"):
        return _check_content(rule_id, obs, location, excerpt)
    if rule_id.startswith("dns."):
        return _check_dns(rule_id, obs)
    return None


class PassiveVerifier:
    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def verify(self, hypothesis_id: str) -> VerificationOutcome:
        detail = self._memory.get_hypothesis(hypothesis_id)
        if detail is None:
            raise LookupError("Hypothesis not found")
        return self.verify_detail(detail)

    def verify_detail(self, detail: HypothesisDetail) -> VerificationOutcome:
        rule_id = detail.rule_id
        if not rule_id.startswith(PASSIVE_RULE_PREFIXES):
            raise ValueError("Hypothesis is not a passive-analysis hypothesis")
        citations = [
            item
            for item in detail.evidence
            if isinstance(item.content, dict)
            and item.content.get("source") == "passive_analysis"
            and item.stance == "supports"
        ]
        if not citations:
            return VerificationOutcome(
                verdict="inconclusive",
                summary=(
                    f"No citation evidence is linked for rule {rule_id}; "
                    "the hypothesis stays possible."
                ),
                method=METHOD,
                checked_observation_ids=(),
                evidence_digest=hashlib.sha256(b"no-citations").hexdigest(),
            )

        checked: list[str] = []
        digest_parts: list[str] = []
        any_missing = False
        any_false = False
        for evidence in citations:
            observation_id = evidence.observation_id
            content = evidence.content if isinstance(evidence.content, dict) else {}
            location = str(content.get("location") or "")
            excerpt = str(content.get("excerpt") or "")
            if not observation_id:
                any_missing = True
                continue
            observation = self._memory.get_observation(observation_id)
            if observation is None or observation.session_id != detail.session_id:
                any_missing = True
                continue
            if observation_id not in checked:
                checked.append(observation_id)
            digest_parts.append(f"{observation_id}|{rule_id}|{location}|{excerpt}")
            result = _check_rule(rule_id, observation, location, excerpt)
            if result is None:
                any_missing = True
            elif result is False:
                any_false = True

        digest = hashlib.sha256(
            "\n".join(sorted(digest_parts)).encode("utf-8")
        ).hexdigest()
        unresolved_contradictions = [
            item.summary
            for item in detail.evidence
            if item.stance == "contradicts"
            and item.provenance != "inferred"
            and not (
                isinstance(item.content, dict)
                and item.content.get("source") == "passive_verification"
            )
        ]
        if (
            checked
            and not any_missing
            and not any_false
            and unresolved_contradictions
        ):
            verdict = "inconclusive"
            summary = (
                f"Independent re-check passed citations for rule {rule_id}, but "
                f"{len(unresolved_contradictions)} contradicting evidence item(s) "
                "need operator review before verification."
            )
        elif checked and not any_missing and not any_false:
            verdict = "passed"
            summary = (
                f"Independent re-check passed for rule {rule_id} against "
                f"{len(checked)} cited observation(s)."
            )
        elif checked and not any_missing and any_false:
            verdict = "failed"
            summary = (
                f"Independent re-check failed for rule {rule_id}: the cited "
                "stored observation no longer supports the condition."
            )
        else:
            verdict = "inconclusive"
            summary = (
                f"Independent re-check could not confirm rule {rule_id}: "
                "cited observation data is missing or incomplete."
            )
        return VerificationOutcome(
            verdict=verdict,
            summary=summary[:500],
            method=METHOD,
            checked_observation_ids=tuple(checked),
            evidence_digest=digest,
        )


passive_verifier = PassiveVerifier()
