import os
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

from app.core.scope import configured_scope_domains, normalize_domain
from app.models.investigation import Observation, ObservationCreate
from app.services.investigation_memory import (
    InvestigationMemory,
    ScopeViolationError,
    investigation_memory,
)


BROWSER_AUTOMATION_ENV_VAR = "NITO_BROWSER_AUTOMATION_ENABLED"
MAX_HTML_BYTES = 512 * 1024
MAX_URL_LENGTH = 2048
MAX_LINKS = 50
MAX_FORMS = 25
MAX_FIELDS_PER_FORM = 40
MAX_HEADINGS = 10
MAX_SUMMARY_TEXT = 200


def browser_automation_enabled() -> bool:
    """Live browser automation is opt-in and off by default."""
    value = os.environ.get(BROWSER_AUTOMATION_ENV_VAR, "")
    return value.strip().lower() in {"1", "true", "yes", "on"}


def normalize_scoped_url(
    url: str,
    *,
    allowed_domains: set[str] | None = None,
) -> tuple[str, str]:
    """Validate a URL against the authorized scope and return (url, host)."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    url = url.strip()
    if not url or len(url) > MAX_URL_LENGTH:
        raise ValueError("URL must be between 1 and 2048 characters")

    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"}:
        raise ScopeViolationError("Only http and https URLs are allowed")
    if parts.username or parts.password:
        raise ScopeViolationError("URLs with embedded credentials are not allowed")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc
    if port not in {None, 80, 443}:
        raise ScopeViolationError("Non-default URL ports are outside the browser adapter scope")

    try:
        host = normalize_domain(parts.hostname or "")
    except ValueError as exc:
        raise ValueError("URL must use a fully qualified domain name") from exc

    try:
        allowed = configured_scope_domains() if allowed_domains is None else allowed_domains
    except ValueError as exc:
        raise ScopeViolationError(
            "Authorized security scope is not configured; URL was not opened"
        ) from exc
    if host not in allowed:
        raise ScopeViolationError("URL host is outside the authorized security scope")

    path = parts.path or "/"
    normalized = urlunsplit((parts.scheme.lower(), host, path, parts.query, ""))
    return normalized, host


class ObservedField(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str
    type: str


class ObservedForm(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    action: str
    method: str
    fields: list[ObservedField] = Field(default_factory=list)


class ExtractedPage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str
    host: str
    title: str
    headings: list[str] = Field(default_factory=list)
    links: list[str] = Field(default_factory=list)
    forms: list[ObservedForm] = Field(default_factory=list)


class _PageParser(HTMLParser):
    """Collect bounded page structure without storing field values or scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.headings: list[str] = []
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._in_title = False
        self._heading_parts: list[str] | None = None
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: (value or "") for name, value in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in {"h1", "h2"}:
            self._heading_parts = []
        elif tag == "a":
            href = values.get("href", "").strip()
            if href and len(self.links) < MAX_LINKS * 4:
                self.links.append(href)
        elif tag == "form":
            if len(self.forms) >= MAX_FORMS:
                self._current_form = None
                return
            method = values.get("method", "").strip().lower()
            self._current_form = {
                "action": values.get("action", "").strip(),
                "method": method if method in {"get", "post"} else "get",
                "fields": [],
            }
            self.forms.append(self._current_form)
        elif tag in {"input", "textarea", "select"}:
            if self._current_form is None:
                return
            fields = self._current_form["fields"]
            if len(fields) >= MAX_FIELDS_PER_FORM:
                return
            field_type = values.get("type") if tag == "input" else tag
            field_name = values.get("name", "").strip() or values.get("id", "").strip()
            fields.append(
                {
                    "name": field_name[:100],
                    "type": (field_type or "text").strip().lower()[:24] or "text",
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag in {"h1", "h2"} and self._heading_parts is not None:
            text = " ".join("".join(self._heading_parts).split())
            if text and len(self.headings) < MAX_HEADINGS:
                self.headings.append(text[:120])
            self._heading_parts = None
        elif tag == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        elif self._heading_parts is not None:
            self._heading_parts.append(data)


def _bounded_text(parts: list[str], limit: int = MAX_SUMMARY_TEXT) -> str:
    text = " ".join("".join(parts).split())
    return text[:limit]


def _is_http_url(value: str) -> bool:
    try:
        return urlsplit(value).scheme.lower() in {"http", "https"}
    except ValueError:
        return False


def extract_page(html: str, url: str, host: str) -> ExtractedPage:
    """Turn one bounded HTML document into page structure for Investigation Memory."""
    if not isinstance(html, str) or not html:
        raise ValueError("HTML document must be a non-empty string")
    if len(html.encode("utf-8", errors="ignore")) > MAX_HTML_BYTES:
        raise ValueError("HTML document exceeds the maximum supported size")

    parser = _PageParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise ValueError("HTML document could not be parsed") from exc

    links: list[str] = []
    seen: set[str] = set()
    for href in parser.links:
        resolved = urljoin(url, href).split("#", 1)[0]
        if not _is_http_url(resolved) or resolved in seen:
            continue
        seen.add(resolved)
        links.append(resolved[:512])
        if len(links) >= MAX_LINKS:
            break

    forms: list[ObservedForm] = []
    for raw in parser.forms:
        action = urljoin(url, raw["action"] or url).split("#", 1)[0]
        forms.append(
            ObservedForm(
                action=action[:512],
                method=raw["method"],
                fields=[ObservedField(**field) for field in raw["fields"]],
            )
        )

    return ExtractedPage(
        url=url,
        host=host,
        title=_bounded_text(parser.title_parts),
        headings=parser.headings,
        links=links,
        forms=forms,
    )


class BrowserResearch:
    """Record scoped browser observations into Investigation Memory.

    This service never opens a network connection by itself. Operators or the
    optional Playwright adapter submit an HTML document plus its URL, and the
    adapter stores only bounded page structure.
    """

    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def record_document(
        self,
        session_id: str,
        *,
        url: str,
        html: str,
        recorded_by: str,
    ) -> list[Observation]:
        normalized_url, host = normalize_scoped_url(url)
        page = extract_page(html, normalized_url, host)

        summary = f"Observed page {page.url}"
        if page.title:
            summary = f"Observed page '{page.title}' at {page.url}"
        observations = [
            self._memory.add_observation(
                session_id,
                ObservationCreate(
                    kind="page",
                    target=host,
                    summary=summary[:500],
                    data={
                        "url": page.url,
                        "title": page.title,
                        "headings": page.headings,
                        "form_count": len(page.forms),
                        "links": page.links,
                    },
                ),
                recorded_by=recorded_by,
            )
        ]

        for form in page.forms:
            path = urlsplit(form.action).path or "/"
            field_names = ", ".join(
                field.name or field.type for field in form.fields[:8]
            )
            form_summary = (
                f"Form {form.method.upper()} {path} with {len(form.fields)} field(s)"
            )
            if field_names:
                form_summary = f"{form_summary}: {field_names}"
            observations.append(
                self._memory.add_observation(
                    session_id,
                    ObservationCreate(
                        kind="form",
                        target=host,
                        summary=form_summary[:500],
                        data={
                            "url": page.url,
                            "action": form.action,
                            "method": form.method,
                            "fields": [field.model_dump() for field in form.fields],
                        },
                    ),
                    recorded_by=recorded_by,
                )
            )
        return observations


class PlaywrightBrowserSession:
    """Optional live browser adapter. Disabled unless explicitly enabled.

    Every navigation and subresource request is checked against the configured
    domain allowlist; out-of-scope requests are aborted before they leave the
    process. Playwright is an optional dependency and is imported lazily.
    """

    def __init__(
        self,
        session_id: str,
        *,
        recorded_by: str,
        research: BrowserResearch | None = None,
        timeout_ms: int = 15000,
    ) -> None:
        self._session_id = session_id
        self._recorded_by = recorded_by
        self._research = research or browser_research
        self._timeout_ms = max(1000, min(timeout_ms, 60000))

    def observe(self, url: str) -> list[Observation]:
        if not browser_automation_enabled():
            raise RuntimeError(
                "Live browser automation is disabled; set "
                f"{BROWSER_AUTOMATION_ENV_VAR}=true to opt in"
            )
        normalized_url, _ = normalize_scoped_url(url)
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise RuntimeError(
                "Playwright is not installed; install it only when live browser "
                "observation is explicitly enabled"
            ) from exc

        allowed = configured_scope_domains()
        with sync_playwright() as driver:
            browser = driver.chromium.launch(headless=True)
            try:
                context = browser.new_context(java_script_enabled=False)
                page = context.new_page()

                def guard(route, request) -> None:
                    try:
                        normalize_scoped_url(request.url, allowed_domains=allowed)
                    except (ValueError, ScopeViolationError):
                        route.abort()
                        return
                    route.continue_()

                page.route("**/*", guard)
                page.goto(
                    normalized_url,
                    timeout=self._timeout_ms,
                    wait_until="domcontentloaded",
                )
                html = page.content()
            finally:
                browser.close()

        return self._research.record_document(
            self._session_id,
            url=normalized_url,
            html=html,
            recorded_by=self._recorded_by,
        )


browser_research = BrowserResearch()
