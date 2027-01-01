from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.browser_research import BrowserSessionCreate, BrowserSessionStatus
from app.models.investigation import Observation
from app.services.browser_explorer import (
    get_exploration,
    resume_exploration,
    start_exploration,
    stop_exploration,
)
import re

from app.services.browser_research import (
    MAX_HTML_BYTES,
    browser_automation_enabled,
    browser_research,
)
from app.services.passive_capture import (
    MAX_HEADER_COUNT,
    MAX_HEADER_VALUE,
)
from app.services.investigation_memory import ScopeViolationError


router = APIRouter(tags=["Browser Research"])

# Paths are mounted under the /investigations prefix by the parent router.


MAX_HEADER_NAME_LENGTH = 128
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
# C0 control characters (0x00-0x1F) and DEL (0x7F) are prohibited in
# header values. A real HTTP parser treats them as line breaks or rejects
# them, so accepting them would let a caller forge additional headers.
_HEADER_VALUE_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class DocumentSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(min_length=8, max_length=2048)
    html: str = Field(min_length=1, max_length=MAX_HTML_BYTES)
    request_origin: str | None = Field(default=None, max_length=2048)
    tls: dict[str, Any] | None = None
    headers: dict[str, Any] | None = None

    @field_validator("headers")
    @classmethod
    def _validate_headers(cls, value: Any) -> dict[str, str] | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("headers must be an object")
        if len(value) > MAX_HEADER_COUNT:
            raise ValueError(
                f"headers may contain at most {MAX_HEADER_COUNT} entries"
            )
        normalized: dict[str, str] = {}
        for raw_name, raw_value in value.items():
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise ValueError("header names must be non-empty strings")
            name = raw_name.strip()
            if len(name) > MAX_HEADER_NAME_LENGTH:
                raise ValueError(
                    f"header name exceeds {MAX_HEADER_NAME_LENGTH} characters"
                )
            if not _HEADER_NAME_RE.match(name):
                raise ValueError("header name contains invalid characters")
            if not isinstance(raw_value, str):
                raise ValueError("header values must be strings")
            if _HEADER_VALUE_CONTROL_RE.search(raw_value):
                raise ValueError(
                    "header values must not contain control characters"
                )
            if len(raw_value) > MAX_HEADER_VALUE:
                raise ValueError(
                    f"header value exceeds {MAX_HEADER_VALUE} characters"
                )
            normalized[name] = raw_value
        return normalized


@router.get("/browser/status")
def get_browser_research_status(
    principal: str = Depends(require_approval_principal),
):
    """Report whether opt-in live browser automation is enabled."""
    return {"automation_enabled": browser_automation_enabled()}


@router.post(
    "/sessions/{session_id}/browser/observations",
    response_model=list[Observation],
    status_code=201,
)
def record_browser_document(
    session_id: str,
    data: DocumentSubmission,
    principal: str = Depends(require_approval_principal),
):
    """Store bounded page structure from one scoped HTML document."""
    try:
        return browser_research.record_document(
            session_id,
            url=data.url,
            html=data.html,
            recorded_by=principal,
            headers=data.headers,
            request_origin=data.request_origin,
            tls=data.tls,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404,
            detail=sanitize_error_message(exc),
        ) from exc
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=403,
            detail=sanitize_error_message(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=sanitize_error_message(exc),
        ) from exc


@router.post(
    "/sessions/{session_id}/browser/sessions",
    response_model=BrowserSessionStatus,
    status_code=201,
)
def start_browser_exploration(
    session_id: str,
    data: BrowserSessionCreate,
    principal: str = Depends(require_approval_principal),
):
    """Start an allowlist-scoped autonomous exploration session."""
    try:
        return start_exploration(
            session_id, data=data, recorded_by=principal
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail=sanitize_error_message(exc)
        ) from exc
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=403, detail=sanitize_error_message(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=sanitize_error_message(exc)
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=409, detail=sanitize_error_message(exc)
        ) from exc


@router.get(
    "/sessions/{session_id}/browser/sessions/{browser_session_id}",
    response_model=BrowserSessionStatus,
)
def get_browser_exploration(
    session_id: str,
    browser_session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Return persisted crawl status and the per-page visit/check log."""
    try:
        return get_exploration(session_id, browser_session_id)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail=sanitize_error_message(exc)
        ) from exc


@router.post(
    "/sessions/{session_id}/browser/sessions/{browser_session_id}/stop",
    response_model=BrowserSessionStatus,
)
def stop_browser_exploration(
    session_id: str,
    browser_session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Stop a running crawl session between requests."""
    try:
        return stop_exploration(session_id, browser_session_id)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail=sanitize_error_message(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail=sanitize_error_message(exc)
        ) from exc


@router.post(
    "/sessions/{session_id}/browser/sessions/{browser_session_id}/resume",
    response_model=BrowserSessionStatus,
)
def resume_browser_exploration(
    session_id: str,
    browser_session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Resume a stopped or interrupted crawl from its persisted frontier."""
    try:
        return resume_exploration(
            session_id,
            browser_session_id,
            recorded_by=principal,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail=sanitize_error_message(exc)
        ) from exc
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=403, detail=sanitize_error_message(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail=sanitize_error_message(exc)
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=409, detail=sanitize_error_message(exc)
        ) from exc
