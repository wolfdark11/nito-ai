from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.agents.registry import Agent, registry


router = APIRouter(
    prefix="/api/agents",
    tags=["Agents"]
)


class AgentCreate(BaseModel):
    id: str
    name: str
    description: str = ""
    capabilities: list[str] = Field(default_factory=list)


class AgentStatusUpdate(BaseModel):
    status: Literal["idle", "running", "disabled"]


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
        return agent

    except ValueError:
        raise HTTPException(
            status_code=409,
            detail="Agent already exists"
        )


@router.get("/{agent_id}")
async def get_agent(agent_id: str):
    agent = registry.get(agent_id)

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
    agent = registry.update_status(
        agent_id,
        data.status
    )

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return agent
