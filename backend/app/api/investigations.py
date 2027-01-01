from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.investigation import (
    EvidenceCreate,
    EvidenceRecord,
    Hypothesis,
    HypothesisCreate,
    HypothesisDetail,
    HypothesisStatusUpdate,
    Observation,
    ObservationCreate,
)
from app.services.investigation_memory import (
    ScopeViolationError,
    investigation_memory,
)


router = APIRouter(prefix="/investigations", tags=["Investigations"])


@router.post(
    "/sessions/{session_id}/observations",
    response_model=Observation,
    status_code=201,
)
def add_investigation_observation(
    session_id: str,
    data: ObservationCreate,
    principal: str = Depends(require_approval_principal),
):
    """Record a scoped observation for the authenticated operator."""
    try:
        return investigation_memory.add_observation(
            session_id,
            data,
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


@router.get(
    "/sessions/{session_id}/observations",
    response_model=list[Observation],
)
def list_investigation_observations(
    session_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """List persisted observations newest first for an authenticated operator."""
    observations = investigation_memory.list_observations(
        session_id,
        limit=limit,
        offset=offset,
    )
    if observations is None:
        raise HTTPException(status_code=404, detail="Investigation session not found")
    return observations


@router.post(
    "/sessions/{session_id}/hypotheses",
    response_model=Hypothesis,
    status_code=201,
)
def create_investigation_hypothesis(
    session_id: str,
    data: HypothesisCreate,
    principal: str = Depends(require_approval_principal),
):
    """Persist a new hypothesis in the discovered state; never verifies it."""
    try:
        return investigation_memory.create_hypothesis(
            session_id,
            data,
            created_by=principal,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404,
            detail=sanitize_error_message(exc),
        ) from exc


@router.get(
    "/sessions/{session_id}/hypotheses",
    response_model=list[Hypothesis],
)
def list_investigation_hypotheses(
    session_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """List persisted hypotheses newest first for an authenticated operator."""
    hypotheses = investigation_memory.list_hypotheses(
        session_id,
        limit=limit,
        offset=offset,
    )
    if hypotheses is None:
        raise HTTPException(status_code=404, detail="Investigation session not found")
    return hypotheses


@router.get(
    "/hypotheses/{hypothesis_id}",
    response_model=HypothesisDetail,
)
def get_investigation_hypothesis(
    hypothesis_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Return one hypothesis with its linked evidence records."""
    hypothesis = investigation_memory.get_hypothesis(hypothesis_id)
    if hypothesis is None:
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    return hypothesis


@router.post(
    "/hypotheses/{hypothesis_id}/status",
    response_model=HypothesisDetail,
)
def update_investigation_hypothesis_status(
    hypothesis_id: str,
    data: HypothesisStatusUpdate,
    principal: str = Depends(require_approval_principal),
):
    """Apply one bounded status transition, enforced with the evidence gate."""
    try:
        return investigation_memory.update_status(
            hypothesis_id,
            data.status,
            updated_by=principal,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404,
            detail=sanitize_error_message(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail=sanitize_error_message(exc),
        ) from exc


@router.post(
    "/hypotheses/{hypothesis_id}/evidence",
    response_model=EvidenceRecord,
    status_code=201,
)
def add_hypothesis_evidence(
    hypothesis_id: str,
    data: EvidenceCreate,
    principal: str = Depends(require_approval_principal),
):
    """Attach provenance-tagged evidence; this does not change hypothesis status."""
    try:
        return investigation_memory.add_evidence(
            hypothesis_id,
            data,
            recorded_by=principal,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404,
            detail=sanitize_error_message(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=sanitize_error_message(exc),
        ) from exc


from app.api.browser_observations import (  # noqa: E402
    router as browser_observations_router,
)

router.include_router(browser_observations_router)


from app.api.research import router as research_router  # noqa: E402

router.include_router(research_router)


from app.api.passive_hypotheses import router as passive_hypotheses_router  # noqa: E402

router.include_router(passive_hypotheses_router)


from app.api.investigation_setup import router as investigation_setup_router  # noqa: E402

router.include_router(investigation_setup_router)
