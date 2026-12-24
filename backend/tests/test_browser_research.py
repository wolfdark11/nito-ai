import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.browser_observations import (
    DocumentSubmission,
    get_browser_research_status,
    record_browser_document,
)
from app.core.scope import SCOPE_ENV_VAR
from app.models.plan import ExecutionPlan
from app.services.browser_research import (
    BROWSER_AUTOMATION_ENV_VAR,
    MAX_HTML_BYTES,
    BrowserResearch,
    PlaywrightBrowserSession,
    extract_page,
    normalize_scoped_url,
)
from app.services.investigation_memory import (
    ScopeViolationError,
    investigation_memory,
)
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


SAMPLE_PAGE = """
<!doctype html>
<html>
  <head><title>  Support Portal  </title></head>
  <body>
    <h1>Support Center</h1>
    <h2>Upload a receipt</h2>
    <a href="/login">Sign in</a>
    <a href="/support/upload">Upload receipt</a>
    <a href="https://outside.example.test/tracker">External link</a>
    <a href="#top">Back to top</a>
    <form action="/support/upload" method="POST">
      <input type="hidden" name="csrf_token" value="do-not-store-this-value">
      <input name="order_reference" type="text">
      <input type="file" name="receipt">
      <label for="note">Note</label>
      <textarea id="note" name="note"></textarea>
      <select name="priority"><option>Low</option></select>
      <button type="submit">Send</button>
    </form>
    <script>var secret = "must not be captured";</script>
  </body>
</html>
"""


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test,api.example.test")


def _make_approved_session(plan_id: str) -> str:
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


@pytest.fixture
def session_id(allowed_scope):
    return _make_approved_session("browser-research-plan")


def test_extract_page_keeps_bounded_structure_and_drops_values_and_scripts():
    page = extract_page(SAMPLE_PAGE, "https://app.example.test/support", "app.example.test")

    assert page.title == "Support Portal"
    assert page.headings == ["Support Center", "Upload a receipt"]
    assert len(page.forms) == 1
    form = page.forms[0]
    assert form.method == "post"
    assert form.action == "https://app.example.test/support/upload"
    assert [field.name for field in form.fields] == [
        "csrf_token",
        "order_reference",
        "receipt",
        "note",
        "priority",
    ]
    assert "do-not-store-this-value" not in str(page.model_dump())
    assert "must not be captured" not in str(page.model_dump())

    assert "https://app.example.test/login" in page.links
    assert "https://app.example.test/support/upload" in page.links
    assert "https://outside.example.test/tracker" in page.links
    assert all("#" not in link for link in page.links)
    assert all(link not in {"mailto:", "javascript:void(0)"} for link in page.links)


def test_extract_page_filters_non_http_links_and_bounds_large_documents():
    html = '<a href="mailto:a@example.test">x</a><a href="javascript:void(0)">y</a>'
    page = extract_page(html, "https://app.example.test/", "app.example.test")
    assert page.links == []

    with pytest.raises(ValueError, match="maximum supported size"):
        extract_page("a" * (MAX_HTML_BYTES + 1), "https://app.example.test/", "app.example.test")
    with pytest.raises(ValueError, match="non-empty"):
        extract_page("", "https://app.example.test/", "app.example.test")


def test_normalize_scoped_url_allows_only_allowlisted_hosts_and_https_paths(allowed_scope):
    url, host = normalize_scoped_url("https://APP.example.test/support?page=2#section")
    assert (url, host) == ("https://app.example.test/support?page=2", "app.example.test")
    assert normalize_scoped_url("http://api.example.test")[0] == "http://api.example.test/"

    with pytest.raises(ScopeViolationError, match="outside the authorized"):
        normalize_scoped_url("https://outside.example.test/")
    with pytest.raises(ScopeViolationError, match="Non-default URL ports"):
        normalize_scoped_url("https://app.example.test:8443/")
    with pytest.raises(ScopeViolationError, match="Only http and https"):
        normalize_scoped_url("file:///etc/passwd")
    with pytest.raises(ScopeViolationError, match="credentials"):
        normalize_scoped_url("https://user:pass@app.example.test/")
    with pytest.raises(ValueError, match="fully qualified"):
        normalize_scoped_url("https://127.0.0.1/")


def test_normalize_scoped_url_fails_closed_without_configured_scope(monkeypatch):
    monkeypatch.delenv(SCOPE_ENV_VAR, raising=False)

    with pytest.raises(ScopeViolationError, match="not configured"):
        normalize_scoped_url("https://app.example.test/")


def test_record_document_persists_page_and_form_observations(session_id):
    observations = BrowserResearch().record_document(
        session_id,
        url="https://app.example.test/support",
        html=SAMPLE_PAGE,
        recorded_by="operator-1",
    )

    assert [item.kind for item in observations] == ["page", "form"]
    assert observations[0].target == "app.example.test"
    assert observations[0].data["title"] == "Support Portal"
    assert observations[0].data["form_count"] == 1
    assert observations[0].recorded_by == "operator-1"
    assert observations[1].data["action"] == "https://app.example.test/support/upload"
    assert "receipt" in observations[1].summary

    stored = investigation_memory.list_observations(session_id)
    assert [item.observation_id for item in stored] == [
        observations[1].observation_id,
        observations[0].observation_id,
    ]


def test_record_document_rejects_out_of_scope_url_and_stores_nothing(session_id):
    with pytest.raises(ScopeViolationError):
        BrowserResearch().record_document(
            session_id,
            url="https://outside.example.test/support",
            html=SAMPLE_PAGE,
            recorded_by="operator-1",
        )

    assert investigation_memory.list_observations(session_id) == []


def test_record_document_requires_an_existing_session(allowed_scope):
    with pytest.raises(LookupError):
        BrowserResearch().record_document(
            "missing-session",
            url="https://app.example.test/",
            html="<title>Page</title>",
            recorded_by="operator-1",
        )


def test_record_document_redacts_credentials_in_extracted_values(session_id):
    html = """
    <title>api_key=super-secret-title</title>
    <a href="/login?access_token=abc123">Sign in</a>
    """
    observations = BrowserResearch().record_document(
        session_id,
        url="https://app.example.test/",
        html=html,
        recorded_by="operator-1",
    )

    assert "super-secret-title" not in observations[0].summary
    assert "abc123" not in str(observations[0].data)
    assert "[REDACTED]" in observations[0].summary


def test_browser_api_records_document_and_maps_errors(session_id):
    submitted = DocumentSubmission(
        url="https://app.example.test/support",
        html=SAMPLE_PAGE,
    )
    observations = record_browser_document(
        session_id,
        submitted,
        principal="operator-1",
    )
    assert len(observations) == 2

    with pytest.raises(HTTPException) as exc:
        record_browser_document(
            session_id,
            DocumentSubmission(url="https://outside.example.test/", html="<title>X</title>"),
            principal="operator-1",
        )
    assert exc.value.status_code == 403

    with pytest.raises(HTTPException) as exc:
        record_browser_document(
            "missing-session",
            DocumentSubmission(url="https://app.example.test/", html="<title>X</title>"),
            principal="operator-1",
        )
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        record_browser_document(
            session_id,
            DocumentSubmission(url="https://localhost/", html="<title>X</title>"),
            principal="operator-1",
        )
    assert exc.value.status_code == 400

    with pytest.raises(ValidationError):
        DocumentSubmission(url="https://app.example.test/", html="a" * (MAX_HTML_BYTES + 1))
    with pytest.raises(ValidationError):
        DocumentSubmission(url="https://app.example.test/", html="<title>X</title>", extra="no")


def test_live_browser_automation_is_disabled_by_default(session_id, monkeypatch):
    monkeypatch.delenv(BROWSER_AUTOMATION_ENV_VAR, raising=False)
    assert get_browser_research_status(principal="operator-1") == {
        "automation_enabled": False
    }

    browser_session = PlaywrightBrowserSession(session_id, recorded_by="operator-1")
    with pytest.raises(RuntimeError, match="disabled"):
        browser_session.observe("https://app.example.test/")

    monkeypatch.setenv(BROWSER_AUTOMATION_ENV_VAR, "true")
    assert get_browser_research_status(principal="operator-1") == {
        "automation_enabled": True
    }
    with pytest.raises(ScopeViolationError):
        PlaywrightBrowserSession(session_id, recorded_by="operator-1").observe(
            "https://outside.example.test/"
        )
