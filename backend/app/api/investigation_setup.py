from fastapi import APIRouter, Depends, HTTPException

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.investigation_setup import (
    InvestigationCapabilities,
    ScopePreflightRequest,
    ScopePreflightResponse,
    WebAuditImportRequest,
    WebAuditImportResult,
)
from app.services.investigation_memory import ScopeViolationError
from app.services.investigation_setup import build_capabilities, preflight_scope
from app.services.web_audit_memory_bridge import web_audit_memory_bridge


# Mounted under the /investigations prefix by the parent router.
router = APIRouter(tags=["Investigation Setup"])


@router.post("/scope/preflight", response_model=ScopePreflightResponse)
def preflight_investigation_scope(
    data: ScopePreflightRequest,
    principal: str = Depends(require_approval_principal),
):
    """Read-only preflight for the form. The Policy Gate remains authoritative."""
    return preflight_scope(data.target)


@router.get("/capabilities", response_model=InvestigationCapabilities)
def investigation_capabilities(
    principal: str = Depends(require_approval_principal),
):
    """Report dynamic backend capability and configuration availability."""
    return build_capabilities()


@router.post(
    "/sessions/{session_id}/imports/web-application-audit",
    response_model=WebAuditImportResult,
    status_code=201,
)
def import_web_application_audit_task(
    session_id: str,
    data: WebAuditImportRequest,
    principal: str = Depends(require_approval_principal),
):
    """Import sanitized response metadata from a completed audit task."""
    try:
        return web_audit_memory_bridge.import_completed_task(
            session_id,
            data.task_id,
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
