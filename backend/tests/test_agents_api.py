import pytest
from fastapi import HTTPException

from app.agents.registry import AgentAlreadyExistsError, AgentRegistry
from app.api import agents as agents_api


class FakeAgentRegistry:
    def __init__(self):
        self.agents = {}

    def register(self, agent):
        if agent.id in self.agents:
            raise AgentAlreadyExistsError("Agent already exists")
        normalized = AgentRegistry._normalize_capabilities(agent.capabilities)
        stored = agent.model_copy(update={"capabilities": normalized})
        self.agents[agent.id] = stored
        return stored

    def get(self, agent_id):
        return self.agents.get(agent_id)

    def list_all(self):
        return list(self.agents.values())

    def update_capabilities(self, agent_id, capabilities):
        normalized = AgentRegistry._normalize_capabilities(capabilities)
        agent = self.agents.get(agent_id)
        if agent is None:
            return None
        updated = agent.model_copy(update={"capabilities": normalized})
        self.agents[agent_id] = updated
        return updated

    def update_status(self, agent_id, status):
        agent = self.agents.get(agent_id)
        if agent is None:
            return None
        updated = agent.model_copy(update={"status": status})
        self.agents[agent_id] = updated
        return updated


@pytest.fixture
def fake_registry(monkeypatch):
    registry = FakeAgentRegistry()
    monkeypatch.setattr(agents_api, "registry", registry)
    return registry


@pytest.mark.anyio
async def test_agent_api_registers_and_returns_capabilities(fake_registry):
    response = await agents_api.create_agent(
        agents_api.AgentCreate(
            id="api-agent",
            name="API Agent",
            capabilities=[" web_audit ", "WEB_AUDIT", "http_analysis"],
        )
    )

    assert response.capabilities == ["web_audit", "http_analysis"]


@pytest.mark.anyio
async def test_agent_api_updates_capabilities(fake_registry):
    await agents_api.create_agent(
        agents_api.AgentCreate(id="update-agent", name="Update Agent")
    )

    response = await agents_api.update_agent_capabilities(
        "update-agent",
        agents_api.AgentCapabilitiesUpdate(
            capabilities=["network_scan", "http_analysis"]
        ),
    )

    assert response.capabilities == ["network_scan", "http_analysis"]


@pytest.mark.anyio
async def test_agent_api_returns_404_for_unknown_agent_capability_update(fake_registry):
    with pytest.raises(HTTPException) as error:
        await agents_api.update_agent_capabilities(
            "missing-agent",
            agents_api.AgentCapabilitiesUpdate(capabilities=["web_audit"]),
        )

    assert error.value.status_code == 404


@pytest.mark.anyio
async def test_agent_api_rejects_blank_capabilities_with_422(fake_registry):
    await agents_api.create_agent(
        agents_api.AgentCreate(id="invalid-agent", name="Invalid Agent")
    )

    with pytest.raises(HTTPException) as error:
        await agents_api.update_agent_capabilities(
            "invalid-agent",
            agents_api.AgentCapabilitiesUpdate(capabilities=["web_audit", "  "]),
        )

    assert error.value.status_code == 422
    assert fake_registry.get("invalid-agent").capabilities == []


@pytest.mark.anyio
async def test_agent_api_rejects_manual_running_status(fake_registry):
    await agents_api.create_agent(
        agents_api.AgentCreate(id="runtime-agent", name="Runtime Agent")
    )
    fake_registry.update_status("runtime-agent", "running")

    with pytest.raises(HTTPException) as error:
        await agents_api.update_agent_status(
            "runtime-agent",
            agents_api.AgentStatusUpdate(status="disabled"),
        )

    assert error.value.status_code == 409
    assert fake_registry.get("runtime-agent").status == "running"


@pytest.mark.anyio
async def test_agent_api_allows_disabling_idle_agent(fake_registry):
    await agents_api.create_agent(
        agents_api.AgentCreate(id="idle-agent", name="Idle Agent")
    )

    response = await agents_api.update_agent_status(
        "idle-agent",
        agents_api.AgentStatusUpdate(status="disabled"),
    )

    assert response.status == "disabled"


@pytest.mark.anyio
async def test_agent_api_returns_409_for_duplicate_agent(fake_registry):
    payload = agents_api.AgentCreate(id="duplicate-agent", name="Duplicate Agent")
    await agents_api.create_agent(payload)

    with pytest.raises(HTTPException) as error:
        await agents_api.create_agent(payload)

    assert error.value.status_code == 409


@pytest.mark.anyio
async def test_agent_api_returns_422_for_invalid_capabilities_on_create(fake_registry):
    with pytest.raises(HTTPException) as error:
        await agents_api.create_agent(
            agents_api.AgentCreate(
                id="invalid-create-agent",
                name="Invalid Create Agent",
                capabilities=["  "],
            )
        )

    assert error.value.status_code == 422
    assert fake_registry.get("invalid-create-agent") is None
