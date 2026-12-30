import json
from pathlib import Path

import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.models.plan import ExecutionPlan
from app.services.browser_research import BrowserResearch, extract_page
from app.services.investigation_memory import investigation_memory
from app.services.passive_capture import (
    build_header_snapshot,
    build_tls_snapshot,
    normalize_request_origin,
    scan_page_content,
)
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "passive"
FIXTURE_MANIFEST = json.loads(
    (FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8")
)


def _runtime_secrets() -> dict[str, str]:
    """Build synthetic pattern matches at runtime so repo files hold no tokens."""
    return {
        "{{GITHUB_PAT}}": "ghp_" + "0" * 36,
        "{{AWS_ACCESS_KEY}}": "AKIA" + "2" * 16,
        "{{GOOGLE_API_KEY}}": "AIza" + "A" * 35,
        "{{STRIPE_KEY}}": "sk_live_" + "a" * 24,
        "{{SLACK_TOKEN}}": "xoxb-" + "0" * 12 + "-" + "0" * 18,
        "{{PRIVATE_KEY_HEADER}}": "-----BEGIN " + "RSA PRIVATE KEY-----",
    }


def _raw_secrets() -> tuple[str, ...]:
    return (
        "ghp_" + "0" * 36,
        "AKIA" + "2" * 16,
        "AIza" + "A" * 35,
        "sk_live_" + "a" * 24,
        "xoxb-" + "0" * 12 + "-" + "0" * 18,
        "BEGIN " + "RSA PRIVATE KEY",
    )


def _render_fixture(page: str) -> tuple[dict, str]:
    url = f"https://app.example.test/{page}"
    entry = FIXTURE_MANIFEST[url]
    html = (FIXTURE_DIR / entry["file"]).read_text(encoding="utf-8")
    for placeholder, value in _runtime_secrets().items():
        html = html.replace(placeholder, value)
    return entry, html


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")


def _make_investigation_session(plan_id: str) -> str:
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": plan_id,
            "goal": "Review an authorized web application",
            "authorized_scope": "app.example.test only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "headers",
                    "title": "Review security headers",
                    "action": "web_security_headers",
                }
            ],
        }
    )
    plan_store.create(plan)
    plan_store.approve(
        plan.plan_id,
        approved_by="operator-1",
        approval_note="Reviewed ownership and authorized scope",
    )
    return plan_session_store.create(plan.plan_id).session_id


def _record_fixture(session_id: str, page: str, filename: str = "") -> None:
    entry, html = _render_fixture(page)
    BrowserResearch().record_document(
        session_id,
        url=f"https://app.example.test/{page}",
        html=html,
        recorded_by="operator-1",
        headers=entry.get("headers", {}),
        request_origin=entry.get("request_origin"),
        tls=entry.get("tls"),
    )


def test_header_snapshot_filters_sensitive_headers_and_redacts_values():
    synthetic = _raw_secrets()[0]
    snapshot = build_header_snapshot(
        {
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "Set-Cookie": "session=super-secret-cookie; HttpOnly",
            "Authorization": "Bearer abcdef",
            "X-Custom-Header": "drop-me",
            "X-Powered-By": "php/7.4 " + synthetic,
        }
    )
    assert snapshot["content-security-policy"] == "default-src 'self'"
    assert snapshot["x-frame-options"] == "DENY"
    assert "set-cookie" not in snapshot
    assert "authorization" not in snapshot
    assert "x-custom-header" not in snapshot
    serialized = json.dumps(snapshot)
    assert "super-secret-cookie" not in serialized
    assert synthetic not in serialized
    assert "[REDACTED:gitleaks:github-pat]" in snapshot["x-powered-by"]


def test_scan_page_content_masks_secrets_and_debug_output():
    _entry, html = _render_fixture("secrets")
    page = extract_page(html, "https://app.example.test/secrets", "app.example.test")
    findings = scan_page_content(page.text, {})
    pattern_ids = {finding["pattern_id"] for finding in findings}
    assert {
        "gitleaks:github-pat",
        "gitleaks:aws-access-token",
        "gitleaks:gcp-api-key",
        "gitleaks:stripe-access-token",
        "gitleaks:slack-access-token",
        "gitleaks:private-key",
        "debug:python-traceback",
        "debug:sql-error",
    }.issubset(pattern_ids)
    serialized = json.dumps(findings)
    for raw in _raw_secrets():
        assert raw not in serialized
    assert "[REDACTED:gitleaks:github-pat]" in serialized
    for finding in findings:
        assert finding["location"]
        assert finding["redacted_excerpt"]
        assert isinstance(finding["match_length"], int)
        assert finding["category"] in {"secret", "debug"}


def test_tls_and_request_origin_normalization():
    assert normalize_request_origin("https://app.example.test/") == (
        "https://app.example.test"
    )
    assert normalize_request_origin("https://user:pass@app.example.test/") is None
    assert normalize_request_origin("not a url") is None
    tls = build_tls_snapshot(
        {"protocol": "TLSv1.2", "issuer": "CA", "not_after": "2030-01-01T00:00:00Z"}
    )
    assert tls == {
        "protocol": "TLSv1.2",
        "issuer": "CA",
        "not_after": "2030-01-01T00:00:00Z",
    }
    assert build_tls_snapshot(None) is None


def test_record_page_stores_redacted_headers_and_findings(allowed_scope):
    session_id = _make_investigation_session("passive-capture-plan")
    _record_fixture(session_id, "missing", "missing.html")
    _record_fixture(session_id, "secrets", "secrets.html")
    observations = investigation_memory.list_observations(
        session_id, limit=100, offset=0
    )
    assert observations is not None
    page_observations = {obs.data["url"]: obs for obs in observations if obs.kind == "page"}
    missing = page_observations["https://app.example.test/missing"]
    assert missing.data["response_headers"]["server"] == "nginx/1.18.0"
    assert "set-cookie" not in missing.data["response_headers"]
    assert missing.data["content_findings"] == []
    assert "text" not in missing.data

    secrets = page_observations["https://app.example.test/secrets"]
    serialized = json.dumps(secrets.data)
    for raw in _raw_secrets():
        assert raw not in serialized
    assert secrets.data["content_findings"]
