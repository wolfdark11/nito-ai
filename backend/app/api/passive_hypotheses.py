from fastapi import APIRouter, Depends, HTTPException

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.passive_analysis import (
    AssetInventoryBridgeRequest,
    AssetInventoryBridgeResult,
    PassiveAnalysisResult,
    PassiveVerificationResult,
)
from app.services.asset_memory_bridge import asset_memory_bridge
from app.services.investigation_memory import ScopeViolationError
from app.services.passive_analysis import passive_analysis_engine

router = APIRouter(tags=["Passive Hypotheses"])


@router.post(
    "/sessions/{session_id}/passive-analysis",
    response_model=PassiveAnalysisResult,
    status_code=201,
)
def run_passive_analysis(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Generate cited priority 1-4 hypotheses and run independent verification."""
    try:
        return passive_analysis_engine.analyze(
            session_id, recorded_by=principal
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


@router.post(
    "/hypotheses/{hypothesis_id}/verify",
    response_model=PassiveVerificationResult,
    status_code=201,
)
def verify_passive_hypothesis(
    hypothesis_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Re-run independent stored-evidence verification for a passive hypothesis."""
    try:
        return passive_analysis_engine.verify_hypothesis(
            hypothesis_id, recorded_by=principal
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail=sanitize_error_message(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=sanitize_error_message(exc)
        ) from exc


@router.post(
    "/sessions/{session_id}/imports/asset-inventory",
    response_model=AssetInventoryBridgeResult,
    status_code=201,
)
def import_asset_inventory_task(
    session_id: str,
    data: AssetInventoryBridgeRequest,
    principal: str = Depends(require_approval_principal),
):
    """Import passive DNS records from a completed asset inventory task."""
    try:
        return asset_memory_bridge.import_completed_task(
            session_id, data.task_id, recorded_by=principal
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
