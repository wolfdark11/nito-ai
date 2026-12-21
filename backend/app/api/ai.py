from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.ai.planner import ai_planner
from app.ai.providers import ProviderError
from app.ai.router import gateway
from app.core.approval_auth import require_approval_principal
from app.core.error_sanitizer import sanitize_error_message
from app.models.plan import ExecutionPlan


router = APIRouter(prefix="/ai", tags=["AI"])


class PlanProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    goal: str = Field(min_length=3, max_length=300)
    authorized_scope: str = Field(min_length=3, max_length=500)
    allow_cloud: bool = False


@router.get("/providers")
def list_ai_providers(principal: str = Depends(require_approval_principal)):
    """List provider availability without exposing credentials or secret values."""
    return [
        {"name": name, "kind": config.kind, "model": config.model, "enabled": config.enabled}
        for name, config in gateway.configs.items()
    ]


@router.get("/usage")
def get_ai_usage(principal: str = Depends(require_approval_principal)):
    """Return process-local token and configured-price usage aggregates."""
    return gateway.usage.snapshot()


@router.post("/plans/propose", response_model=ExecutionPlan)
async def propose_plan(
    data: PlanProposalRequest,
    principal: str = Depends(require_approval_principal),
):
    """Ask a configured AI provider for a proposal; never executes or approves it."""
    try:
        return await ai_planner.propose(
            goal=data.goal,
            authorized_scope=data.authorized_scope,
            allow_cloud=data.allow_cloud,
        )
    except ProviderError as exc:
        raise HTTPException(status_code=503, detail=sanitize_error_message(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc)) from exc
