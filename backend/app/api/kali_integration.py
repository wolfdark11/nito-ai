import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError

from app.agents.kali_evidence_import import AGENT_ID, KaliEvidenceInput
from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.core.task_input_validation import validate_agent_task_input
from app.models.task import Task, TaskCreate
from app.services.task_manager import task_manager


router = APIRouter(prefix="/integrations/kali", tags=["Kali Integration"])
MAX_EVIDENCE_REQUEST_BYTES = 640 * 1024


async def _read_bounded_json(request: Request) -> Any:
    """Read a small JSON body without buffering an unbounded client upload."""
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_EVIDENCE_REQUEST_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Kali evidence request exceeds the configured size limit",
            )
        chunks.append(chunk)

    try:
        return json.loads(b"".join(chunks))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Kali evidence request must contain valid JSON") from exc


def import_kali_evidence(
    payload: Any,
    principal: str,
) -> Task:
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
        input={
            "parameters": evidence.model_dump(),
            "submitted_by": principal,
        },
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


@router.post("/evidence", response_model=Task, status_code=201)
async def receive_kali_evidence(
    request: Request,
    principal: str = Depends(require_approval_principal),
):
    """Accept a bounded JSON export and create a pending task only."""
    payload = await _read_bounded_json(request)
    return import_kali_evidence(payload, principal=principal)
