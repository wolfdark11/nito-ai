from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


BrowserSessionState = Literal[
    "running",
    "stopped",
    "completed",
    "failed",
    "timed_out",
    "recoverable",
]
PageCheckStatus = Literal["observed", "not_applicable"]


class CrawlPolicy(BaseModel):
    """Bounded limits for one autonomous browser exploration session.

    ``min_request_delay_ms`` is a configurable minimum delay between requests
    so a crawl does not burst traffic at the target domain.
    """

    model_config = ConfigDict(extra="forbid", strict=True)

    max_pages: int = Field(default=20, ge=1, le=100)
    max_depth: int = Field(default=2, ge=0, le=5)
    per_page_timeout_ms: int = Field(default=15000, ge=1000, le=60000)
    total_timeout_ms: int = Field(default=120000, ge=1000, le=600000)
    min_request_delay_ms: int = Field(default=400, ge=0, le=60000)


class PageCheck(BaseModel):
    """One passive structural check recorded for a visited page.

    A check records what was observed. It never labels a vulnerability.
    """

    model_config = ConfigDict(extra="forbid", strict=True)

    check_id: str = Field(min_length=1, max_length=64)
    vulnerability_class: str = Field(min_length=1, max_length=64)
    status: PageCheckStatus
    detail: str = Field(default="", max_length=500)


class VisitedPage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(min_length=1, max_length=2048)
    title: str = Field(default="", max_length=200)
    depth: int = Field(default=0, ge=0, le=10)
    checks: list[PageCheck] = Field(default_factory=list)
    form_count: int = Field(default=0, ge=0)
    link_count: int = Field(default=0, ge=0)
    skipped_link_count: int = Field(default=0, ge=0)


class QueuedUrl(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(min_length=1, max_length=2048)
    depth: int = Field(default=0, ge=0, le=10)


class SkippedUrl(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(default="", max_length=2048)
    reason: str = Field(min_length=1, max_length=200)


class BrowserSessionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=8, max_length=2048)
    policy: CrawlPolicy = Field(default_factory=CrawlPolicy)


class BrowserSessionStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    browser_session_id: str
    investigation_session_id: str
    start_url: str
    status: BrowserSessionState
    policy: CrawlPolicy
    visited_pages: list[VisitedPage] = Field(default_factory=list)
    queued_urls: list[QueuedUrl] = Field(default_factory=list)
    skipped_urls: list[SkippedUrl] = Field(default_factory=list)
    started_at: datetime
    updated_at: datetime
    stopped_at: datetime | None = None
    last_error: str = Field(default="", max_length=500)
