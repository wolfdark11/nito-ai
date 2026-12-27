from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.core.task_input_validation import validate_agent_task_input
from app.core.execution_engine import execution_engine
from app.models.execution import ExecutionHistoryRecord
from app.models.task import Task, TaskCreate, TaskStatus
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager

router = APIRouter(prefix="/tasks", tags=["Tasks"])


@router.post("/")
def create_task(
    task_data: TaskCreate,
    principal: str = Depends(require_approval_principal),
):
    """Create a pending task record for an authenticated operator."""
    try:
        validate_agent_task_input(task_data.agent_id, task_data.input)
        return task_manager.create_task(task_data)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=sanitize_error_message(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Task could not be created",
        ) from exc


@router.get("/")
def list_tasks(
    status: TaskStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    try:
        return task_manager.list_tasks(
            status=status,
            limit=limit,
            offset=offset,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Tasks could not be listed",
        ) from exc


@router.get("/{task_id}")
def get_task(
    task_id: str,
    principal: str = Depends(require_approval_principal),
):
    task = task_manager.get_task(task_id)

    if task is None:
        raise HTTPException(
            status_code=404,
            detail="Task not found"
        )

    return task


@router.get(
    "/{task_id}/history",
    response_model=list[ExecutionHistoryRecord],
)
def get_task_execution_history(
    task_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    before_id: int | None = Query(default=None, gt=0),
    principal: str = Depends(require_approval_principal),
):
    """Return the execution audit history for an authenticated operator."""
    task = task_manager.get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")

    try:
        return execution_history.get_by_task(
            task_id,
            limit=limit,
            before_id=before_id,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Execution history could not be retrieved",
        ) from exc


@router.post("/{task_id}/cancel")
def cancel_task(
    task_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Cancel a task before execution begins; running work is not interrupted."""
    try:
        cancelled = task_manager.cancel_before_execution(task_id)
        if cancelled is None:
            raise HTTPException(status_code=404, detail="Task not found")
    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail=sanitize_error_message(exc),
        ) from exc

    return cancelled


@router.post("/{task_id}/retry", response_model=Task, status_code=201)
def retry_task(
    task_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Create a fresh pending task from a failed or cancelled task."""
    source = task_manager.get_task(task_id)
    if source is None:
        raise HTTPException(status_code=404, detail="Task not found")
    if source.status not in {"failed", "cancelled"}:
        raise HTTPException(
            status_code=409,
            detail="Only failed or cancelled tasks can be retried",
        )
    if task_manager.is_orchestration_managed(source.id):
        raise HTTPException(
            status_code=409,
            detail="Orchestration-managed tasks must be retried through a new plan run",
        )

    retry_data = TaskCreate(
        title=source.title,
        description=source.description,
        agent_id=source.agent_id,
        input=source.input,
    )
    try:
        validate_agent_task_input(retry_data.agent_id, retry_data.input)
        return task_manager.create_task(retry_data)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=sanitize_error_message(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Retry task could not be created",
        ) from exc


@router.post("/{task_id}/queue")
async def queue_task(
    task_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Queue an existing task only for an authenticated operator."""
    task = task_manager.get_task(task_id)

    if task is None:
        raise HTTPException(
            status_code=404,
            detail="Task not found"
        )

    queued_task = None
    try:
        queued_task = task_manager.update_status(task_id, "queued")
        await execution_engine.enqueue_task(task_id)
        return queued_task

    except (ValueError, RuntimeError) as exc:
        if queued_task is not None:
            try:
                task_manager.update_status(task_id, "cancelled")
            except Exception as rollback_error:
                raise HTTPException(
                    status_code=500,
                    detail="Task enqueue failed and its queued state could not be rolled back",
                ) from rollback_error

        raise HTTPException(
            status_code=400,
            detail=sanitize_error_message(exc)
        ) from exc
