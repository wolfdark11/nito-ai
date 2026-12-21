from fastapi import APIRouter, HTTPException

from app.models.task import TaskCreate
from app.services.orchestrator import OrchestrationError, orchestrator
from app.models.plan import ExecutionPlan, PlanValidationResult, StoredExecutionPlan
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
