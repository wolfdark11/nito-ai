from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.investigation import Observation
from app.services.browser_research import (
    MAX_HTML_BYTES,
    browser_automation_enabled,
    browser_research,
)
from app.services.investigation_memory import ScopeViolationError


router = APIRouter(tags=["Browser Research"])

# Paths are mounted under the /investigations prefix by the parent router.


class DocumentSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(min_length=8, max_length=2048)
    html: str = Field(min_length=1, max_length=MAX_HTML_BYTES)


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
