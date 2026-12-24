from fastapi import APIRouter, Depends, HTTPException

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.research import (
    DebateResult,
    HypothesisGenerationResult,
    KaliBridgeRequest,
    KaliBridgeResult,
    LoopPlan,
    LoopStepResult,
    SiteMap,
    VerificationSummary,
)
from app.services.investigation_memory import ScopeViolationError
from app.services.kali_memory_bridge import kali_memory_bridge
from app.services.research_engines import (
    discovery_engine,
    evidence_verification,
    hypothesis_debate,
    hypothesis_engine,
    research_loop,
)


router = APIRouter(tags=["Research Engines"])


def _not_found(exc: Exception) -> HTTPException:
    return HTTPException(status_code=404, detail=sanitize_error_message(exc))


def _forbidden(exc: Exception) -> HTTPException:
    return HTTPException(status_code=403, detail=sanitize_error_message(exc))


def _bad_request(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=sanitize_error_message(exc))


@router.get("/sessions/{session_id}/discovery", response_model=SiteMap)
def get_session_site_map(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Return the bounded site and feature map built from stored observations."""
    try:
        return discovery_engine.build_site_map(session_id)
    except LookupError as exc:
        raise _not_found(exc) from exc


@router.post(
    "/sessions/{session_id}/hypotheses/generate",
    response_model=HypothesisGenerationResult,
    status_code=201,
)
def generate_session_hypotheses(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Generate deterministic hypotheses from observations; never verifies them."""
    try:
        return hypothesis_engine.generate(session_id, created_by=principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ScopeViolationError as exc:
        raise _forbidden(exc) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.post(
    "/hypotheses/{hypothesis_id}/debate",
    response_model=DebateResult,
    status_code=201,
)
def run_hypothesis_debate(
    hypothesis_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Record specialist critiques as inferred evidence; never changes status."""
    try:
        return hypothesis_debate.run(hypothesis_id, recorded_by=principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.get(
    "/hypotheses/{hypothesis_id}/verification",
    response_model=VerificationSummary,
)
def get_hypothesis_verification(
    hypothesis_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Summarize evidence provenance, review flags, and the verified gate."""
    try:
        return evidence_verification.summarize(hypothesis_id)
    except LookupError as exc:
        raise _not_found(exc) from exc


@router.get(
    "/sessions/{session_id}/research-loop",
    response_model=LoopPlan,
)
def get_session_research_loop_plan(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Preview the next pending stage of the bounded research loop."""
    try:
        return research_loop.plan(session_id)
    except LookupError as exc:
        raise _not_found(exc) from exc


@router.post(
    "/sessions/{session_id}/research-loop/step",
    response_model=LoopStepResult,
    status_code=201,
)
def step_session_research_loop(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Run one explicit loop step. Never changes hypothesis status."""
    try:
        return research_loop.step(session_id, principal=principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.post(
    "/sessions/{session_id}/imports/kali",
    response_model=KaliBridgeResult,
    status_code=201,
)
def import_kali_task_into_memory(
    session_id: str,
    data: KaliBridgeRequest,
    principal: str = Depends(require_approval_principal),
):
    """Link a completed Kali import task as operator-supplied evidence."""
    try:
        return kali_memory_bridge.import_completed_task(
            session_id,
            data.task_id,
            recorded_by=principal,
        )
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ScopeViolationError as exc:
        raise _forbidden(exc) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc
