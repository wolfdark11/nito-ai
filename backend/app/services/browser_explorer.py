import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4

from app.core.error_sanitizer import sanitize_error_message
from app.core.scope import configured_scope_domains
from app.models.browser_research import (
    BrowserSessionCreate,
    BrowserSessionStatus,
    PageCheck,
    QueuedUrl,
    SkippedUrl,
    VisitedPage,
)
from app.services.browser_research import (
    ExtractedPage,
    browser_research,
    extract_page,
    normalize_scoped_url,
)
from app.services.browser_session_store import (
    BrowserSessionStore,
    browser_session_store,
)
from app.services.investigation_memory import (
    InvestigationMemory,
    ScopeViolationError,
    investigation_memory,
)


MAX_SKIPPED_LOGGED = 100
MAX_SKIPPED_DETAIL = 200
SECURITY_HEADER_NAMES = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


class FetchError(RuntimeError):
    """A scoped document could not be retrieved."""


class FetchTimeout(TimeoutError):
    """A scoped document exceeded its per-page timeout."""


@dataclass(frozen=True)
class FetchResult:
    url: str
    html: str
    headers: dict[str, str] = field(default_factory=dict)


class DocumentFetcher(Protocol):
    def __enter__(self) -> "DocumentFetcher": ...

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any: ...

    def fetch(self, url: str, *, timeout_ms: int = 15000) -> FetchResult: ...


def run_page_checks(
    page: ExtractedPage,
    headers: dict[str, str],
) -> list[PageCheck]:
    """Record passive structural checks for one page. Never labels a finding."""
    checks: list[PageCheck] = []
    lowered = {
        str(name).lower(): str(value)
        for name, value in (headers or {}).items()
        if isinstance(name, str)
    }
    if lowered:
        present = [name for name in SECURITY_HEADER_NAMES if name in lowered]
        missing = [name for name in SECURITY_HEADER_NAMES if name not in lowered]
        checks.append(
            PageCheck(
                check_id="security_headers",
                vulnerability_class="security_misconfiguration",
                status="observed",
                detail=(
                    f"Present: {', '.join(present) or 'none'}. "
                    f"Missing: {', '.join(missing) or 'none'}."
                )[:500],
            )
        )
    else:
        checks.append(
            PageCheck(
                check_id="security_headers",
                vulnerability_class="security_misconfiguration",
                status="not_applicable",
                detail="No response headers were available from the fetcher.",
            )
        )

    field_types = [
        field.type for form in page.forms for field in form.fields
    ]
    checks.append(
        PageCheck(
            check_id="forms_inventory",
            vulnerability_class="input_validation",
            status="observed" if page.forms else "not_applicable",
            detail=(
                f"{len(page.forms)} form(s) recorded with methods and field types; "
                "no values submitted."
                if page.forms
                else "No forms were observed on this page."
            ),
        )
    )
    checks.append(
        PageCheck(
            check_id="upload_fields",
            vulnerability_class="file_handling",
            status="observed" if "file" in field_types else "not_applicable",
            detail=(
                f"{field_types.count('file')} file input(s) observed; no file submitted."
                if "file" in field_types
                else "No file input fields were observed on this page."
            ),
        )
    )
    checks.append(
        PageCheck(
            check_id="auth_forms",
            vulnerability_class="authentication",
            status="observed" if "password" in field_types else "not_applicable",
            detail=(
                f"{field_types.count('password')} password field(s) observed; no credentials submitted."
                if "password" in field_types
                else "No password fields were observed on this page."
            ),
        )
    )
    checks.append(
        PageCheck(
            check_id="links_inventory",
            vulnerability_class="discovery",
            status="observed" if page.links else "not_applicable",
            detail=(
                f"{len(page.links)} http(s) link(s) observed for further in-scope exploration."
                if page.links
                else "No http(s) links were observed on this page."
            ),
        )
    )
    return checks


class BrowserExplorer:
    """Autonomous, allowlist-scoped, multi-page explorer using an injected fetcher.

    The explorer never submits forms and never stores field values, credentials,
    cookies, scripts, or file contents. It records bounded page structure and
    passive checks in Investigation Memory.
    """

    def __init__(
        self,
        *,
        memory: InvestigationMemory | None = None,
        research: Any = None,
        store: BrowserSessionStore | None = None,
        clock: Any = None,
        sleep: Any = None,
    ) -> None:
        self._memory = memory or investigation_memory
        self._research = research or browser_research
        self._store = store or browser_session_store
        self._clock = clock or time.time
        self._sleep = sleep or time.sleep

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def create_session(
        self,
        investigation_session_id: str,
        *,
        data: BrowserSessionCreate,
        recorded_by: str,
    ) -> BrowserSessionStatus:
        normalized_url, _ = normalize_scoped_url(data.url)
        if (
            self._memory.list_observations(
                investigation_session_id, limit=1, offset=0
            )
            is None
        ):
            raise LookupError("Investigation session not found")
        now = self._now()
        status = BrowserSessionStatus(
            browser_session_id=str(uuid4()),
            investigation_session_id=investigation_session_id,
            start_url=normalized_url,
            status="running",
            policy=data.policy,
            visited_pages=[],
            queued_urls=[QueuedUrl(url=normalized_url, depth=0)],
            skipped_urls=[],
            started_at=now,
            updated_at=now,
            stopped_at=None,
            last_error="",
        )
        self._store.save(status, recorded_by=recorded_by)
        return status

    def get_session(self, browser_session_id: str) -> BrowserSessionStatus | None:
        return self._store.get(browser_session_id)

    @staticmethod
    def _add_skipped(
        skipped: list[SkippedUrl],
        seen: set[tuple[str, str]],
        *,
        url: str,
        reason: str,
    ) -> None:
        bounded_reason = reason[:MAX_SKIPPED_DETAIL]
        key = (url[:2048], bounded_reason)
        if key in seen or len(skipped) >= MAX_SKIPPED_LOGGED:
            return
        seen.add(key)
        skipped.append(SkippedUrl(url=url[:2048], reason=bounded_reason))

    def _save(
        self,
        status: BrowserSessionStatus,
        *,
        recorded_by: str,
        last_request_at: float | None,
    ) -> None:
        # Preserve an external stop request that arrived while a page was being fetched.
        existing = self._store.get(status.browser_session_id)
        if (
            existing is not None
            and existing.status == "stopped"
            and status.status == "running"
        ):
            status = status.model_copy(
                update={
                    "status": "stopped",
                    "stopped_at": existing.stopped_at or self._now(),
                }
            )
        status = status.model_copy(update={"updated_at": self._now()})
        self._store.save(
            status,
            recorded_by=recorded_by,
            last_request_at=last_request_at,
        )

    def _finish(
        self,
        status: BrowserSessionStatus,
        state: str,
        *,
        recorded_by: str,
        last_request_at: float | None,
        last_error: str = "",
    ) -> BrowserSessionStatus:
        now = self._now()
        final = status.model_copy(
            update={
                "status": state,
                "updated_at": now,
                "stopped_at": now,
                "last_error": last_error[:500],
            }
        )
        self._store.save(
            final, recorded_by=recorded_by, last_request_at=last_request_at
        )
        return final

    def run_session(
        self,
        browser_session_id: str,
        *,
        fetcher: DocumentFetcher,
        recorded_by: str,
    ) -> BrowserSessionStatus:
        status = self._store.get(browser_session_id)
        if status is None:
            raise LookupError("Browser session not found")
        if status.status != "running":
            return status

        policy = status.policy
        deadline = self._clock() + (policy.total_timeout_ms / 1000.0)
        min_delay_s = policy.min_request_delay_ms / 1000.0
        per_page_timeout_ms = policy.per_page_timeout_ms
        visited = {page.url for page in status.visited_pages}
        queued = list(status.queued_urls)
        queued_urls = {entry.url for entry in queued}
        skipped = list(status.skipped_urls)
        skipped_seen = {(item.url, item.reason) for item in skipped}
        visited_pages = list(status.visited_pages)
        last_request_at = self._store.get_last_request_at(browser_session_id)

        try:
            while True:
                current = self._store.get(browser_session_id)
                if current is None:
                    raise LookupError("Browser session not found")
                if current.status != "running":
                    return current
                if len(visited_pages) >= policy.max_pages:
                    return self._finish(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        "completed",
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                    )
                if not queued:
                    return self._finish(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        "completed",
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                    )
                if self._clock() >= deadline:
                    return self._finish(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        "timed_out",
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                        last_error="Total time budget reached; remaining URLs were not visited.",
                    )

                entry = queued.pop(0)
                queued_urls.discard(entry.url)
                if entry.url in visited:
                    continue

                # Minimum delay between requests to respect target rate limits.
                if last_request_at is not None and min_delay_s > 0:
                    wait = min_delay_s - (self._clock() - last_request_at)
                    if wait > 0:
                        if self._clock() + wait > deadline:
                            return self._finish(
                                current.model_copy(
                                    update={
                                        "visited_pages": visited_pages,
                                        "queued_urls": [entry] + queued,
                                        "skipped_urls": skipped,
                                    }
                                ),
                                "timed_out",
                                recorded_by=recorded_by,
                                last_request_at=last_request_at,
                                last_error=(
                                    "Total time budget would be exceeded while "
                                    "waiting for the minimum request delay."
                                ),
                            )
                        self._sleep(wait)

                # Re-check the server-side allowlist immediately before every request.
                try:
                    normalized_url, _host = normalize_scoped_url(entry.url)
                except ScopeViolationError as exc:
                    self._add_skipped(
                        skipped, skipped_seen, url=entry.url, reason=str(exc)
                    )
                    continue
                except ValueError as exc:
                    self._add_skipped(
                        skipped, skipped_seen, url=entry.url, reason=str(exc)
                    )
                    continue

                started_at = self._clock()
                try:
                    result = fetcher.fetch(
                        normalized_url, timeout_ms=per_page_timeout_ms
                    )
                except FetchTimeout as exc:
                    last_request_at = self._clock()
                    self._add_skipped(
                        skipped,
                        skipped_seen,
                        url=normalized_url,
                        reason=str(exc) or "fetch_timeout",
                    )
                    self._save(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                    )
                    continue
                except Exception as exc:
                    last_request_at = self._clock()
                    self._add_skipped(
                        skipped,
                        skipped_seen,
                        url=normalized_url,
                        reason=f"fetch_failed: {sanitize_error_message(exc)}",
                    )
                    self._save(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                    )
                    continue

                last_request_at = self._clock()
                elapsed_ms = (last_request_at - started_at) * 1000
                if elapsed_ms > per_page_timeout_ms:
                    self._add_skipped(
                        skipped,
                        skipped_seen,
                        url=normalized_url,
                        reason="fetch_timeout",
                    )
                    self._save(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                    )
                    continue

                # Redirect targets must also pass the server-side allowlist.
                try:
                    final_url, final_host = normalize_scoped_url(result.url)
                except (ScopeViolationError, ValueError) as exc:
                    self._add_skipped(
                        skipped,
                        skipped_seen,
                        url=result.url or normalized_url,
                        reason=f"out_of_scope_redirect: {exc}",
                    )
                    self._save(
                        current.model_copy(
                            update={
                                "visited_pages": visited_pages,
                                "queued_urls": queued,
                                "skipped_urls": skipped,
                            }
                        ),
                        recorded_by=recorded_by,
                        last_request_at=last_request_at,
                    )
                    continue
                if final_url in visited:
                    continue

                try:
                    page = extract_page(result.html, final_url, final_host)
                except ValueError as exc:
                    self._add_skipped(
                        skipped,
                        skipped_seen,
                        url=final_url,
                        reason=f"invalid_document: {sanitize_error_message(exc)}",
                    )
                    continue

                checks = run_page_checks(page, result.headers)
                next_depth = entry.depth + 1
                skipped_links = 0
                new_entries: list[QueuedUrl] = []
                if next_depth <= policy.max_depth:
                    candidates = list(page.links) + [
                        form.action for form in page.forms if form.action
                    ]
                    for candidate in candidates:
                        try:
                            candidate_url, _ = normalize_scoped_url(candidate)
                        except (ScopeViolationError, ValueError) as exc:
                            skipped_links += 1
                            self._add_skipped(
                                skipped,
                                skipped_seen,
                                url=candidate,
                                reason=str(exc),
                            )
                            continue
                        if candidate_url in visited or candidate_url in queued_urls:
                            continue
                        if (
                            len(visited_pages) + len(queued) + len(new_entries)
                            >= policy.max_pages + 4
                        ):
                            break
                        new_entries.append(
                            QueuedUrl(url=candidate_url, depth=next_depth)
                        )
                        queued_urls.add(candidate_url)

                self._research.record_extracted_page(
                    status.investigation_session_id,
                    page,
                    recorded_by=recorded_by,
                    checks=[check.model_dump() for check in checks],
                    visit_index=len(visited_pages),
                    depth=entry.depth,
                    skipped_link_count=skipped_links,
                )
                visited.add(final_url)
                visited_pages.append(
                    VisitedPage(
                        url=final_url,
                        title=page.title[:200],
                        depth=entry.depth,
                        checks=checks,
                        form_count=len(page.forms),
                        link_count=len(page.links),
                        skipped_link_count=skipped_links,
                    )
                )
                queued.extend(new_entries)
                self._save(
                    current.model_copy(
                        update={
                            "visited_pages": visited_pages,
                            "queued_urls": queued,
                            "skipped_urls": skipped,
                        }
                    ),
                    recorded_by=recorded_by,
                    last_request_at=last_request_at,
                )
        except Exception as exc:
            current = self._store.get(browser_session_id) or status
            return self._finish(
                current.model_copy(
                    update={
                        "visited_pages": visited_pages,
                        "queued_urls": queued,
                        "skipped_urls": skipped,
                    }
                ),
                "failed",
                recorded_by=recorded_by,
                last_request_at=last_request_at,
                last_error=sanitize_error_message(exc),
            )


def default_fetcher() -> DocumentFetcher:
    """Create the optional live Playwright fetcher with its request guard."""
    from app.services.browser_research import PlaywrightDocumentFetcher

    return PlaywrightDocumentFetcher()


browser_explorer = BrowserExplorer()


def _load_session(
    investigation_session_id: str, browser_session_id: str
) -> BrowserSessionStatus:
    session = browser_session_store.get(browser_session_id)
    if session is None or session.investigation_session_id != investigation_session_id:
        raise LookupError("Browser session not found")
    return session


def start_exploration(
    investigation_session_id: str,
    *,
    data: BrowserSessionCreate,
    recorded_by: str,
    fetcher: DocumentFetcher | None = None,
) -> BrowserSessionStatus:
    status = browser_explorer.create_session(
        investigation_session_id, data=data, recorded_by=recorded_by
    )
    if fetcher is None:
        with default_fetcher() as active_fetcher:
            return browser_explorer.run_session(
                status.browser_session_id,
                fetcher=active_fetcher,
                recorded_by=recorded_by,
            )
    return browser_explorer.run_session(
        status.browser_session_id, fetcher=fetcher, recorded_by=recorded_by
    )


def get_exploration(
    investigation_session_id: str, browser_session_id: str
) -> BrowserSessionStatus:
    return _load_session(investigation_session_id, browser_session_id)


def stop_exploration(
    investigation_session_id: str, browser_session_id: str
) -> BrowserSessionStatus:
    session = _load_session(investigation_session_id, browser_session_id)
    if session.status in {"stopped", "completed", "timed_out", "failed"}:
        if session.status == "stopped":
            return session
        raise ValueError(f"Browser session is not running (status: {session.status})")
    updated = browser_session_store.set_status(
        browser_session_id,
        "stopped",
        stopped_at=datetime.now(timezone.utc),
    )
    if updated is None:
        raise LookupError("Browser session not found")
    return updated


def resume_exploration(
    investigation_session_id: str,
    browser_session_id: str,
    *,
    recorded_by: str,
    fetcher: DocumentFetcher | None = None,
) -> BrowserSessionStatus:
    session = _load_session(investigation_session_id, browser_session_id)
    if session.status not in {"stopped", "recoverable", "running"}:
        raise ValueError(
            f"Browser session cannot be resumed from status: {session.status}"
        )
    resumed = browser_session_store.set_status(
        browser_session_id, "running", stopped_at=None
    )
    if resumed is None:
        raise LookupError("Browser session not found")
    if fetcher is None:
        with default_fetcher() as active_fetcher:
            return browser_explorer.run_session(
                browser_session_id,
                fetcher=active_fetcher,
                recorded_by=recorded_by,
            )
    return browser_explorer.run_session(
        browser_session_id, fetcher=fetcher, recorded_by=recorded_by
    )
