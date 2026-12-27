from app.api import agents as agents_api
import pytest

from app.agents.registry import Agent


class FakeAgentRegistry:
    def __init__(self):
        self.calls = []

    def list_page(self, *, limit, offset):
        self.calls.append((limit, offset))
        return [Agent(id="agent-page-item", name="Agent Page Item")]

    def count(self):
        return 17


@pytest.mark.anyio
async def test_agent_list_api_passes_pagination_and_returns_total(monkeypatch):
    registry = FakeAgentRegistry()
    monkeypatch.setattr(agents_api, "registry", registry)

    result = await agents_api.list_agents(limit=20, offset=40)

    assert len(result["agents"]) == 1
    assert result["total"] == 17
    assert result["limit"] == 20
    assert result["offset"] == 40
    assert registry.calls == [(20, 40)]
