from fastapi.testclient import TestClient

from app.api import agents as agents_api
from app.main import app
from app.agents.registry import AgentRegistry


class FakeAgentRegistry:
    def __init__(self):
        self.agents = {}

    def register(self, agent):
        if agent.id in self.agents:
            raise ValueError("Agent already exists")
        capabilities = AgentRegistry._normalize_capabilities(agent.capabilities)
        stored = agent.model_copy(update={"capabilities": capabilities})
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


def test_agent_api_registers_and_returns_capabilities(monkeypatch):
    registry = FakeAgentRegistry()
    monkeypatch.setattr(agents_api, "registry", registry)
    client = TestClient(app)

    response = client.post(
        "/api/agents/",
        json={
            "id": "api-agent",
            "name": "API Agent",
            "capabilities": [" web_audit ", "WEB_AUDIT", "http_analysis"],
        },
    )

    assert response.status_code == 200
    assert response.json()["capabilities"] == ["web_audit", "http_analysis"]


def test_agent_api_updates_capabilities(monkeypatch):
    registry = FakeAgentRegistry()
    monkeypatch.setattr(agents_api, "registry", registry)
    client = TestClient(app)

    created = client.post(
        "/api/agents/",
        json={"id": "update-agent", "name": "Update Agent"},
    )
    assert created.status_code == 200

    response = client.patch(
        "/api/agents/update-agent/capabilities",
        json={"capabilities": ["network_scan", "http_analysis"]},
    )

    assert response.status_code == 200
    assert response.json()["capabilities"] == ["network_scan", "http_analysis"]


def test_agent_api_returns_404_for_unknown_agent_capability_update(monkeypatch):
    monkeypatch.setattr(agents_api, "registry", FakeAgentRegistry())
    client = TestClient(app)

    response = client.patch(
        "/api/agents/missing-agent/capabilities",
        json={"capabilities": ["web_audit"]},
    )

    assert response.status_code == 404


def test_agent_api_rejects_blank_capabilities_with_422(monkeypatch):
    registry = FakeAgentRegistry()
    monkeypatch.setattr(agents_api, "registry", registry)
    client = TestClient(app)

    created = client.post(
        "/api/agents/",
        json={"id": "invalid-agent", "name": "Invalid Agent"},
    )
    assert created.status_code == 200

    response = client.patch(
        "/api/agents/invalid-agent/capabilities",
        json={"capabilities": ["web_audit", "  "]},
    )

    assert response.status_code == 422
    assert registry.get("invalid-agent").capabilities == []
