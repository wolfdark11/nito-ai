import json
import threading
from pathlib import Path

import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.models.browser_research import BrowserSessionCreate, CrawlPolicy
from app.models.plan import ExecutionPlan
from app.services.browser_explorer import (
    BrowserExplorer,
    FetchResult,
    FetchTimeout,
    start_exploration,
    stop_exploration,
    resume_exploration,
)
from app.services.browser_fixture import FixtureDocumentFetcher
from app.services.investigation_memory import (
    ScopeViolationError,
    investigation_memory,
)
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "browser"
ROOT = "https://app.example.test/"
SECRET_VALUES = [
    "hunter2-secret",
    "csrf-secret-value-123",
    "ORD-999-SECRET",
    "private note value",
    "must-not-be-captured",
    "hidden-login-token",
    "never-stored-script-value",
]


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class TimedFetcher:
    """Record the fake clock time of every fetch."""

    def __init__(self, inner: FixtureDocumentFetcher, clock: FakeClock) -> None:
        self._inner = inner
        self._clock = clock
        self.times: list[float] = []

    def __enter__(self) -> "TimedFetcher":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def fetch(self, url: str, *, timeout_ms: int = 15000) -> FetchResult:
        self.times.append(self._clock.time())
        return self._inner.fetch(url, timeout_ms=timeout_ms)


class SlowFetcher:
    def __init__(self, clock: FakeClock, delay_seconds: float) -> None:
        self._clock = clock
        self._delay = delay_seconds

    def fetch(self, url: str, *, timeout_ms: int = 15000) -> FetchResult:
        self._clock.now += self._delay
        return FetchResult(url=url, html="<title>Slow</title>", headers={})


class ThreadTimedFetcher:
    def __init__(
        self,
        inner: FixtureDocumentFetcher,
        clock: FakeClock,
        sink: list[float],
        sink_lock: threading.Lock,
    ) -> None:
        self._inner = inner
        self._clock = clock
        self._sink = sink
        self._sink_lock = sink_lock

    def __enter__(self) -> "ThreadTimedFetcher":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def fetch(self, url: str, *, timeout_ms: int = 15000) -> FetchResult:
        with self._sink_lock:
            self._sink.append(self._clock.time())
        return self._inner.fetch(url, timeout_ms=timeout_ms)


class StopAfterFirstFetcher:
    def __init__(self, session_id: str, inner: FixtureDocumentFetcher) -> None:
        self._session_id = session_id
        self._inner = inner
        self.calls = 0

    def __enter__(self) -> "StopAfterFirstFetcher":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def fetch(self, url: str, *, timeout_ms: int = 15000) -> FetchResult:
        self.calls += 1
        result = self._inner.fetch(url, timeout_ms=timeout_ms)
        if self.calls == 2:
            from app.services.browser_session_store import browser_session_store

            browser_session_store.set_status(self._session_id, "stopped")
        return result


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
    return _make_investigation_session("browser-explorer-plan")


def test_autonomous_exploration_visits_multiple_pages_and_logs_checks(
    investigation_session_id,
):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    fetcher = FixtureDocumentFetcher(FIXTURE_DIR)
    policy = CrawlPolicy(
        max_pages=10, max_depth=2, min_request_delay_ms=0
    )

    status = start_exploration(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
        fetcher=fetcher,
    )

    assert status.status == "completed"
    visited_urls = [page.url for page in status.visited_pages]
    assert visited_urls[0] == ROOT
    # Multiple in-scope pages reached via navigation links, form actions and page links.
    assert "https://app.example.test/support" in visited_urls
    assert "https://app.example.test/login" in visited_urls
    assert "https://app.example.test/dashboard" in visited_urls
    assert "https://app.example.test/support/upload" in visited_urls
    assert len(visited_urls) >= 5
    assert len(visited_urls) == len(set(visited_urls))

    # Out-of-scope and redirect targets are never fetched.
    assert "https://outside.example.test/partner" not in fetcher.calls
    assert "https://outside.example.test/tracker" not in fetcher.calls
    assert "https://outside.example.test/landing" not in fetcher.calls
    skipped = {(item.url, item.reason.split(":")[0]) for item in status.skipped_urls}
    reasons = {reason for _, reason in skipped}
    assert "fetch_failed" in reasons
    assert "out_of_scope_redirect" in reasons
    assert any(
        url == "https://outside.example.test/partner"
        and "outside the authorized" in reason
        for item in status.skipped_urls
        for url, reason in [(item.url, item.reason)]
    )

    # Every visited page logs which passive checks were performed.
    for page in status.visited_pages:
        check_ids = {check.check_id for check in page.checks}
        assert {
            "security_headers",
            "forms_inventory",
            "upload_fields",
            "auth_forms",
            "links_inventory",
        } <= check_ids
    support_page = next(
        page
        for page in status.visited_pages
        if page.url == "https://app.example.test/support"
    )
    support_checks = {check.check_id: check for check in support_page.checks}
    assert support_checks["upload_fields"].status == "observed"
    assert support_checks["forms_inventory"].status == "observed"
    login_page = next(
        page
        for page in status.visited_pages
        if page.url == "https://app.example.test/login"
    )
    assert {c.check_id: c for c in login_page.checks}["auth_forms"].status == "observed"

    observations = investigation_memory.list_observations(
        investigation_session_id, limit=100
    )
    assert observations is not None
    pages = [item for item in observations if item.kind == "page"]
    forms = [item for item in observations if item.kind == "form"]
    assert len(pages) == len(visited_urls)
    assert len(forms) >= 2
    for observation in pages:
        assert observation.data["checks"]
        assert "visit_index" in observation.data
    stored_text = json.dumps(
        [item.model_dump() for item in observations], default=str
    )
    for secret in SECRET_VALUES:
        assert secret not in stored_text


def test_minimum_request_delay_is_enforced_between_requests(
    investigation_session_id,
):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    fetcher = TimedFetcher(FixtureDocumentFetcher(FIXTURE_DIR), clock)
    policy = CrawlPolicy(
        max_pages=3, max_depth=1, min_request_delay_ms=400
    )

    status = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    result = explorer.run_session(
        status.browser_session_id, fetcher=fetcher, recorded_by="operator-1"
    )

    assert result.status == "completed"
    assert len(fetcher.times) == 3
    gaps = [b - a for a, b in zip(fetcher.times, fetcher.times[1:])]
    assert all(gap >= 0.4 - 1e-9 for gap in gaps)
    assert clock.sleeps == pytest.approx([0.4, 0.4])


def test_concurrent_sessions_share_per_host_minimum_delay(allowed_scope):
    investigation_a = _make_investigation_session("browser-concurrent-a")
    investigation_b = _make_investigation_session("browser-concurrent-b")
    clock = FakeClock()
    policy = CrawlPolicy(
        max_pages=2,
        max_depth=1,
        min_request_delay_ms=400,
        total_timeout_ms=600000,
    )
    explorer_a = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    explorer_b = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    session_a = explorer_a.create_session(
        investigation_a,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-a",
    )
    session_b = explorer_b.create_session(
        investigation_b,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-b",
    )

    request_times: list[float] = []
    sink_lock = threading.Lock()
    barrier = threading.Barrier(2)
    results = {}

    def run(name, explorer, browser_id):
        fetcher = ThreadTimedFetcher(
            FixtureDocumentFetcher(FIXTURE_DIR), clock, request_times, sink_lock
        )
        barrier.wait(timeout=5)
        results[name] = explorer.run_session(
            browser_id, fetcher=fetcher, recorded_by=name
        )

    threads = [
        threading.Thread(
            target=run, args=("a", explorer_a, session_a.browser_session_id)
        ),
        threading.Thread(
            target=run, args=("b", explorer_b, session_b.browser_session_id)
        ),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()

    assert results["a"].status == "completed"
    assert results["b"].status == "completed"
    assert len(results["a"].visited_pages) == 2
    assert len(results["b"].visited_pages) == 2
    assert len(request_times) == 4
    ordered = sorted(request_times)
    gaps = [b - a for a, b in zip(ordered, ordered[1:])]
    assert all(gap >= 0.4 - 1e-9 for gap in gaps), gaps
    # The two sessions together could not burst the shared host.
    assert ordered[-1] - ordered[0] >= 3 * 0.4 - 1e-9


def test_max_pages_and_max_depth_are_bounded(investigation_session_id):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    fetcher = FixtureDocumentFetcher(FIXTURE_DIR)
    policy = CrawlPolicy(max_pages=1, max_depth=0, min_request_delay_ms=0)
    status = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    result = explorer.run_session(
        status.browser_session_id, fetcher=fetcher, recorded_by="operator-1"
    )
    assert result.status == "completed"
    assert [page.url for page in result.visited_pages] == [ROOT]
    assert fetcher.calls == [ROOT]


def test_per_page_timeout_skips_page_and_continues(investigation_session_id):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    policy = CrawlPolicy(
        max_pages=2,
        max_depth=1,
        per_page_timeout_ms=1000,
        min_request_delay_ms=0,
    )
    status = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    result = explorer.run_session(
        status.browser_session_id,
        fetcher=SlowFetcher(clock, 2.0),
        recorded_by="operator-1",
    )
    assert result.status == "completed"
    assert result.visited_pages == []
    assert any(item.reason == "fetch_timeout" for item in result.skipped_urls)


def test_fetch_timeout_exception_is_recorded(investigation_session_id):
    class RaisingFetcher:
        def fetch(self, url: str, *, timeout_ms: int = 15000):
            raise FetchTimeout("simulated timeout")

    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    policy = CrawlPolicy(max_pages=1, max_depth=0, min_request_delay_ms=0)
    status = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    result = explorer.run_session(
        status.browser_session_id,
        fetcher=RaisingFetcher(),
        recorded_by="operator-1",
    )
    assert result.status == "completed"
    assert result.visited_pages == []
    assert any(
        item.reason == "simulated timeout" for item in result.skipped_urls
    )


def test_total_time_budget_stops_the_crawl(investigation_session_id):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    fetcher = FixtureDocumentFetcher(FIXTURE_DIR)
    policy = CrawlPolicy(
        max_pages=10,
        max_depth=2,
        total_timeout_ms=1000,
        min_request_delay_ms=400,
    )
    status = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    result = explorer.run_session(
        status.browser_session_id, fetcher=fetcher, recorded_by="operator-1"
    )
    assert result.status == "timed_out"
    assert "time budget" in result.last_error.lower() or "delay" in result.last_error.lower()
    assert len(result.visited_pages) >= 1
    assert result.visited_pages[0].url == ROOT
    assert result.queued_urls


def test_start_rejects_out_of_scope_url_and_unknown_session(allowed_scope):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    with pytest.raises(ScopeViolationError):
        explorer.create_session(
            "missing-session",
            data=BrowserSessionCreate(
                url="https://outside.example.test/",
                policy=CrawlPolicy(min_request_delay_ms=0),
            ),
            recorded_by="operator-1",
        )
    with pytest.raises(LookupError):
        explorer.create_session(
            "missing-session",
            data=BrowserSessionCreate(url=ROOT),
            recorded_by="operator-1",
        )


def test_stopped_crawl_resumes_after_restart_without_duplicates(
    investigation_session_id,
):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    policy = CrawlPolicy(max_pages=10, max_depth=2, min_request_delay_ms=0)
    created = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    first_fetcher = StopAfterFirstFetcher(
        created.browser_session_id, FixtureDocumentFetcher(FIXTURE_DIR)
    )
    stopped = explorer.run_session(
        created.browser_session_id,
        fetcher=first_fetcher,
        recorded_by="operator-1",
    )
    assert stopped.status == "stopped"
    assert len(stopped.visited_pages) == 2
    assert stopped.visited_pages[0].url == ROOT
    assert stopped.visited_pages[1].url == "https://app.example.test/support"
    assert stopped.queued_urls

    # Resume through the public service path to simulate restart recovery.
    completed = resume_exploration(
        investigation_session_id,
        created.browser_session_id,
        recorded_by="operator-2",
        fetcher=FixtureDocumentFetcher(FIXTURE_DIR),
    )
    assert completed.status == "completed"
    visited = [page.url for page in completed.visited_pages]
    assert visited[0] == ROOT
    assert len(visited) == len(set(visited))
    assert len(visited) >= 5


def test_stop_and_resume_service_functions_persist_state(investigation_session_id):
    clock = FakeClock()
    explorer = BrowserExplorer(clock=clock.time, sleep=clock.sleep)
    policy = CrawlPolicy(max_pages=10, max_depth=2, min_request_delay_ms=0)
    status = explorer.create_session(
        investigation_session_id,
        data=BrowserSessionCreate(url=ROOT, policy=policy),
        recorded_by="operator-1",
    )
    browser_id = status.browser_session_id
    from app.services import browser_explorer as module

    stopped = stop_exploration(investigation_session_id, browser_id)
    assert stopped.status == "stopped"
    assert stopped.stopped_at is not None
    # Idempotent stop of an already stopped session.
    assert stop_exploration(investigation_session_id, browser_id).status == "stopped"

    resumed = resume_exploration(
        investigation_session_id,
        browser_id,
        recorded_by="operator-1",
        fetcher=FixtureDocumentFetcher(FIXTURE_DIR),
    )
    assert resumed.status == "completed"
    assert len(resumed.visited_pages) >= 5
    with pytest.raises(ValueError, match="cannot be resumed"):
        resume_exploration(
            investigation_session_id,
            browser_id,
            recorded_by="operator-1",
            fetcher=FixtureDocumentFetcher(FIXTURE_DIR),
        )
    assert module.browser_explorer is not None
