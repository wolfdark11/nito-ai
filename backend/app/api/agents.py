from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.agents.registry import (
    MAX_CAPABILITIES,
    Agent,
    AgentAlreadyExistsError,
    registry,
)
from app.core.approval_auth import require_approval_principal
from app.models.execution import ExecutionHistoryRecord
from app.services.execution_history import execution_history


router = APIRouter(
    prefix="/api/agents",
    tags=["Agents"]
)


class AgentCreate(BaseModel):
    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    capabilities: list[str] = Field(
        default_factory=list,
        max_length=MAX_CAPABILITIES,
    )


class AgentCapabilitiesUpdate(BaseModel):
    capabilities: list[str] = Field(max_length=MAX_CAPABILITIES)


class AgentStatusUpdate(BaseModel):
    status: Literal["idle", "disabled"]


@router.get("/")
async def list_agents(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    agents = registry.list_page(limit=limit, offset=offset)
    return {
        "agents": agents,
        "total": registry.count(),
        "limit": limit,
        "offset": offset,
    }


@router.post("/")
async def create_agent(
    data: AgentCreate,
    principal: str = Depends(require_approval_principal),
):
    try:
        agent = Agent(**data.model_dump())
        registry.register(agent)
        return registry.get(agent.id)

    except AgentAlreadyExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/{agent_id}")
async def get_agent(
    agent_id: str,
    principal: str = Depends(require_approval_principal),
):
    agent = registry.get(agent_id)

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return agent


@router.get(
    "/{agent_id}/history",
    response_model=list[ExecutionHistoryRecord],
)
async def get_agent_execution_history(
    agent_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    before_id: int | None = Query(default=None, gt=0),
    principal: str = Depends(require_approval_principal),
):
    """Return recent execution attempts for an authenticated agent lookup."""
    agent = registry.get(agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")

    try:
        return execution_history.get_by_agent(
            agent_id,
            limit=limit,
            before_id=before_id,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Agent execution history could not be retrieved",
        ) from exc


@router.patch("/{agent_id}/capabilities")
async def update_agent_capabilities(
    agent_id: str,
    data: AgentCapabilitiesUpdate,
    principal: str = Depends(require_approval_principal),
):
    try:
        agent = registry.update_capabilities(
            agent_id,
            data.capabilities
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return agent


@router.patch("/{agent_id}/status")
async def update_agent_status(
    agent_id: str,
    data: AgentStatusUpdate,
    principal: str = Depends(require_approval_principal),
):
    current_agent = registry.get(agent_id)
    if current_agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    if current_agent.status == "running":
        raise HTTPException(
            status_code=409,
            detail="A running agent's status is managed by the execution engine"
        )

    agent = registry.update_status(agent_id, data.status)
    return agent
