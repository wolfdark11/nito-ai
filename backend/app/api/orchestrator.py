from fastapi import APIRouter, HTTPException

from app.models.task import TaskCreate
from app.services.orchestrator import OrchestrationError, orchestrator


router = APIRouter(prefix="/orchestrator", tags=["Orchestrator"])


@router.post("/dispatch")
async def dispatch_task(data: TaskCreate):
    try:
        return await orchestrator.dispatch(data)
    except OrchestrationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
