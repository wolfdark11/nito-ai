from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import ValidationError

from app.agents.kali_evidence_import import AGENT_ID, KaliEvidenceInput
from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.core.task_input_validation import validate_agent_task_input
from app.models.task import Task, TaskCreate
from app.services.task_manager import task_manager


router = APIRouter(prefix="/integrations/kali", tags=["Kali Integration"])


@router.post("/evidence", response_model=Task, status_code=201)
def import_kali_evidence(
    payload: Any = Body(...),
    principal: str = Depends(require_approval_principal),
):
    """Create a pending import task from an authenticated offline evidence export."""
    try:
        evidence = KaliEvidenceInput.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail="Kali evidence payload is invalid",
        ) from exc

    task_data = TaskCreate(
        title="Import offline Kali security evidence",
        description=(
            "Validate and normalize operator-supplied offline evidence. "
            "This task does not execute Kali tools or contact targets."
        ),
        agent_id=AGENT_ID,
        input={"parameters": evidence.model_dump()},
    )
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
            detail="Kali evidence could not be accepted",
        ) from exc
