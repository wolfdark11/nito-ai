from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.browser_observations import (
    get_browser_exploration,
    resume_browser_exploration,
    start_browser_exploration,
    stop_browser_exploration,
)
from app.core.scope import SCOPE_ENV_VAR
from app.models.browser_research import (
    BrowserSessionCreate,
    BrowserSessionStatus,
    CrawlPolicy,
)
from app.models.plan import ExecutionPlan
from app.services.browser_explorer import browser_explorer
from app.services.browser_fixture import FixtureDocumentFetcher
from app.services.browser_research import PlaywrightDocumentFetcher
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "browser"
ROOT = "https://app.example.test/"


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


@pytest.fixture
def investigation_session_id(allowed_scope):
    return _make_investigation_session("browser-api-plan")


@pytest.fixture
def fixture_fetcher(monkeypatch):
    def _fixture_fetcher():
        return FixtureDocumentFetcher(FIXTURE_DIR)

    monkeypatch.setattr(
        "app.services.browser_explorer.default_fetcher", _fixture_fetcher
    )
    return _fixture_fetcher


def test_crawl_policy_defaults_and_bounds():
    policy = CrawlPolicy()
    assert 300 <= policy.min_request_delay_ms <= 500
    assert policy.max_pages == 20
    assert policy.max_depth == 2
    with pytest.raises(ValidationError):
        CrawlPolicy(min_request_delay_ms=-1)
    with pytest.raises(ValidationError):
        CrawlPolicy(max_pages=101)
    with pytest.raises(ValidationError):
        CrawlPolicy(min_request_delay_ms=60001)
    with pytest.raises(ValidationError):
        CrawlPolicy(extra_field=True)


def test_session_create_accepts_nested_policy_dict():
    payload = BrowserSessionCreate(
        url=ROOT,
        policy={"max_pages": 2, "max_depth": 1, "min_request_delay_ms": 350},
    )
    assert payload.policy.max_pages == 2
    assert payload.policy.min_request_delay_ms == 350


def test_start_exploration_api_returns_completed_session_with_log(
    investigation_session_id, fixture_fetcher
):
    data = BrowserSessionCreate(
        url=ROOT,
        policy=CrawlPolicy(max_pages=10, max_depth=2, min_request_delay_ms=0),
    )
    status = start_browser_exploration(
        investigation_session_id, data, principal="operator-1"
    )
    assert isinstance(status, BrowserSessionStatus)
    assert status.status == "completed"
    assert len(status.visited_pages) >= 5
    assert all(page.checks for page in status.visited_pages)

    fetched = get_browser_exploration(
        investigation_session_id, status.browser_session_id, principal="operator-1"
    )
    assert fetched.browser_session_id == status.browser_session_id
    assert [page.url for page in fetched.visited_pages] == [
        page.url for page in status.visited_pages
    ]


def test_start_exploration_api_maps_errors(
    investigation_session_id, fixture_fetcher, monkeypatch
):
    with pytest.raises(HTTPException) as exc:
        start_browser_exploration(
            "missing-session",
            BrowserSessionCreate(url=ROOT, policy=CrawlPolicy(min_request_delay_ms=0)),
            principal="operator-1",
        )
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        start_browser_exploration(
            investigation_session_id,
            BrowserSessionCreate(
                url="https://outside.example.test/",
                policy=CrawlPolicy(min_request_delay_ms=0),
            ),
            principal="operator-1",
        )
    assert exc.value.status_code == 403

    with pytest.raises(HTTPException) as exc:
        start_browser_exploration(
            investigation_session_id,
            BrowserSessionCreate(
                url="https://127.0.0.1/", policy=CrawlPolicy(min_request_delay_ms=0)
            ),
            principal="operator-1",
        )
    assert exc.value.status_code == 400

    def _disabled():
        raise RuntimeError("Live browser automation is disabled")

    monkeypatch.setattr("app.services.browser_explorer.default_fetcher", _disabled)
    with pytest.raises(HTTPException) as exc:
        start_browser_exploration(
            investigation_session_id,
            BrowserSessionCreate(url=ROOT, policy=CrawlPolicy(min_request_delay_ms=0)),
            principal="operator-1",
        )
    assert exc.value.status_code == 409


def test_get_exploration_api_returns_404_for_unknown_or_foreign_session(
    investigation_session_id, fixture_fetcher
):
    with pytest.raises(HTTPException) as exc:
        get_browser_exploration(
            investigation_session_id, "missing-browser-session", principal="operator-1"
        )
    assert exc.value.status_code == 404

    other_session = _make_investigation_session("browser-api-other-plan")
    status = browser_explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(
            url=ROOT, policy=CrawlPolicy(max_pages=1, max_depth=0, min_request_delay_ms=0)
        ),
        recorded_by="operator-1",
    )
    with pytest.raises(HTTPException) as exc:
        get_browser_exploration(
            other_session, status.browser_session_id, principal="operator-1"
        )
    assert exc.value.status_code == 404


def test_stop_and_resume_api_lifecycle(investigation_session_id, fixture_fetcher):
    status = browser_explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(
            url=ROOT, policy=CrawlPolicy(max_pages=10, max_depth=2, min_request_delay_ms=0)
        ),
        recorded_by="operator-1",
    )
    browser_id = status.browser_session_id

    stopped = stop_browser_exploration(
        investigation_session_id, browser_id, principal="operator-1"
    )
    assert stopped.status == "stopped"
    assert stopped.stopped_at is not None

    resumed = resume_browser_exploration(
        investigation_session_id, browser_id, principal="operator-1"
    )
    assert resumed.status == "completed"
    assert len(resumed.visited_pages) >= 5

    with pytest.raises(HTTPException) as exc:
        stop_browser_exploration(
            investigation_session_id, browser_id, principal="operator-1"
        )
    assert exc.value.status_code == 409

    with pytest.raises(HTTPException) as exc:
        resume_browser_exploration(
            investigation_session_id, browser_id, principal="operator-1"
        )
    assert exc.value.status_code == 409


def test_stop_api_returns_404_for_unknown_session(investigation_session_id):
    with pytest.raises(HTTPException) as exc:
        stop_browser_exploration(
            investigation_session_id, "missing-browser-session", principal="operator-1"
        )
    assert exc.value.status_code == 404


def test_playwright_fetcher_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("NITO_BROWSER_AUTOMATION_ENABLED", raising=False)
    with pytest.raises(RuntimeError, match="disabled"):
        with PlaywrightDocumentFetcher():
            pass
