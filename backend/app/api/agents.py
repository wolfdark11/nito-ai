from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.agents.registry import Agent, AgentAlreadyExistsError, registry


router = APIRouter(
    prefix="/api/agents",
    tags=["Agents"]
)


class AgentCreate(BaseModel):
    id: str
    name: str
    description: str = ""
    capabilities: list[str] = Field(default_factory=list)


class AgentCapabilitiesUpdate(BaseModel):
    capabilities: list[str]


class AgentStatusUpdate(BaseModel):
    status: Literal["idle", "disabled"]


@router.get("/")
async def list_agents():
    agents = registry.list_all()
    return {
        "agents": agents,
        "total": len(agents)
    }


@router.post("/")
async def create_agent(data: AgentCreate):
    try:
        agent = Agent(**data.model_dump())
        registry.register(agent)
        return registry.get(agent.id)

    except AgentAlreadyExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/{agent_id}")
async def get_agent(agent_id: str):
    agent = registry.get(agent_id)

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return agent


@router.patch("/{agent_id}/capabilities")
async def update_agent_capabilities(
    agent_id: str,
    data: AgentCapabilitiesUpdate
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
    data: AgentStatusUpdate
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
