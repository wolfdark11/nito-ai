from fastapi import APIRouter, Depends, HTTPException

from app.core.approval_auth import require_approval_principal
from app.models.task import TaskCreate
from app.services.orchestrator import OrchestrationError, orchestrator
from app.models.plan import (
    ApprovalRequest,
    ExecutionPlan,
    PlanValidationResult,
    StoredExecutionPlan,
)
from app.services.plan_validator import validate_execution_plan
from app.services.plan_store import plan_store


router = APIRouter(prefix="/orchestrator", tags=["Orchestrator"])


@router.post("/dispatch")
async def dispatch_task(data: TaskCreate):
    try:
        return await orchestrator.dispatch(data)
    except OrchestrationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/plans/validate", response_model=PlanValidationResult)
async def validate_plan(data: ExecutionPlan):
    """Validate a bounded orchestration DAG without dispatching any tasks."""
    return validate_execution_plan(data)


@router.post("/plans", response_model=StoredExecutionPlan, status_code=201)
async def create_plan(data: ExecutionPlan):
    """Persist a validated plan in a non-executable approval-pending state."""
    validate_execution_plan(data)
    try:
        return plan_store.create(data)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/plans/{plan_id}", response_model=StoredExecutionPlan)
async def get_plan(plan_id: str):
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
