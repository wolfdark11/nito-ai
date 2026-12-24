from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.task import Task, TaskCreate
from app.services.orchestrator import OrchestrationError, orchestrator
from app.models.plan import (
    ApprovalRequest,
    ExecutionPlan,
    PlanValidationResult,
    StoredExecutionPlan,
)
from app.models.run import OrchestrationRun, PlanExecutionProgress
from app.models.session import PreparedPlanSession
from app.services.plan_validator import validate_execution_plan
from app.services.plan_store import plan_store
from app.services.plan_session_store import plan_session_store
from app.services.plan_task_materializer import plan_task_materializer
from app.services.orchestration_scheduler import orchestration_scheduler
from app.services.plan_execution_coordinator import plan_execution_coordinator


router = APIRouter(prefix="/orchestrator", tags=["Orchestrator"])


@router.post("/dispatch")
async def dispatch_task(
    data: TaskCreate,
    principal: str = Depends(require_approval_principal),
):
    """Dispatch a task only for an authenticated operator."""
    try:
        return await orchestrator.dispatch(data)
    except OrchestrationError as exc:
        raise HTTPException(status_code=409, detail=sanitize_error_message(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from exc


@router.post("/plans/validate", response_model=PlanValidationResult)
async def validate_plan(data: ExecutionPlan):
    """Validate a bounded orchestration DAG without dispatching any tasks."""
    return validate_execution_plan(data)


@router.get("/plans", response_model=list[StoredExecutionPlan])
def list_plans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """List recent persisted orchestration plans for an authenticated operator."""
    return plan_store.list(limit=limit, offset=offset)


@router.post("/plans", response_model=StoredExecutionPlan, status_code=201)
async def create_plan(
    data: ExecutionPlan,
    principal: str = Depends(require_approval_principal),
):
    """Persist a validated plan in a non-executable approval-pending state."""
    validate_execution_plan(data)
    try:
        return plan_store.create(data)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/plans/{plan_id}", response_model=StoredExecutionPlan)
async def get_plan(
    plan_id: str,
    principal: str = Depends(require_approval_principal),
):
    stored_plan = plan_store.get(plan_id)
    if stored_plan is None:
        raise HTTPException(status_code=404, detail="Plan not found")
    return stored_plan


@router.post(
    "/plans/{plan_id}/approve",
    response_model=StoredExecutionPlan,
)
async def approve_plan(
    plan_id: str,
    data: ApprovalRequest,
    principal: str = Depends(require_approval_principal),
):
    """Record an authenticated human approval; this never starts execution."""
    try:
        return plan_store.approve(
            plan_id,
            approved_by=principal,
            approval_note=data.approval_note,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/plans/{plan_id}/sessions",
    response_model=PreparedPlanSession,
    status_code=201,
)
async def create_plan_session(
    plan_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Prepare dependency readiness for an approved plan without execution."""
    try:
        return plan_session_store.create(plan_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get(
    "/plans/{plan_id}/sessions",
    response_model=list[PreparedPlanSession],
)
def list_plan_sessions(
    plan_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """List persisted sessions for an approved plan so operators can resume work."""
    try:
        sessions = plan_session_store.list_for_plan(
            plan_id,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if sessions is None:
        raise HTTPException(status_code=404, detail="Plan not found")
    return sessions


@router.get(
    "/sessions/{session_id}",
    response_model=PreparedPlanSession,
)
async def get_plan_session(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    session = plan_session_store.get(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@router.get(
    "/sessions/{session_id}/runs",
    response_model=list[OrchestrationRun],
)
def list_session_runs(
    session_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """List recent persisted runs for an authenticated session."""
    session = plan_session_store.get(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return orchestration_scheduler.list_runs_for_session(
        session_id,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/sessions/{session_id}/runs",
    response_model=OrchestrationRun,
    status_code=201,
)
async def create_orchestration_run(
    session_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return orchestration_scheduler.create_run(session_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post(
    "/runs/{run_id}/materialize",
    response_model=list[Task],
)
async def materialize_plan_tasks(
    run_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Create pending task records for an approved run without queueing them."""
    try:
        return plan_task_materializer.materialize(run_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get(
    "/runs/{run_id}",
    response_model=OrchestrationRun,
)
def get_orchestration_run(
    run_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Retrieve persisted orchestration run progress for an authenticated operator."""
    run = orchestration_scheduler.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Orchestration run not found")
    return run


@router.post(
    "/runs/{run_id}/advance",
    response_model=PlanExecutionProgress,
)
async def advance_orchestration_run(
    run_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return await plan_execution_coordinator.advance(run_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
