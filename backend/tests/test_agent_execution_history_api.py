from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api import agents as agents_api
from app.agents.registry import Agent
from app.models.execution import ExecutionHistoryRecord


class FakeAgentRegistry:
    def __init__(self, agent=None):
        self.agent = agent

    def get(self, agent_id):
        if self.agent is not None and self.agent.id == agent_id:
            return self.agent
        return None


class FakeExecutionHistory:
    def __init__(self, records=None, error=None):
        self.records = records or []
        self.error = error
        self.calls = []

    def get_by_agent(self, agent_id, *, limit=50, before_id=None):
        self.calls.append((agent_id, limit, before_id))
        if self.error:
            raise self.error
        return self.records


@pytest.mark.anyio
async def test_agent_history_endpoint_returns_typed_records_and_cursor(monkeypatch):
    agent = Agent(id="history-agent", name="History Agent")
    now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
    records = [{
        "id": 4,
        "task_id": "history-task",
        "agent_id": agent.id,
        "status": "failed",
        "started_at": now,
        "completed_at": now,
        "result": None,
        "error": "Executor failed",
    }]
    history = FakeExecutionHistory(records)
    monkeypatch.setattr(agents_api, "registry", FakeAgentRegistry(agent))
    monkeypatch.setattr(agents_api, "execution_history", history)

    result = await agents_api.get_agent_execution_history(
        agent.id,
        limit=10,
        before_id=100,
    )
    validated = [ExecutionHistoryRecord.model_validate(item) for item in result]

    assert len(validated) == 1
    assert validated[0].agent_id == agent.id
    assert history.calls == [(agent.id, 10, 100)]


@pytest.mark.anyio
async def test_agent_history_endpoint_returns_404_for_unknown_agent(monkeypatch):
    monkeypatch.setattr(agents_api, "registry", FakeAgentRegistry())
    history = FakeExecutionHistory([{"id": 1}])
    monkeypatch.setattr(agents_api, "execution_history", history)

    with pytest.raises(HTTPException) as exc:
        await agents_api.get_agent_execution_history("missing-agent")

    assert exc.value.status_code == 404
    assert history.calls == []


@pytest.mark.anyio
async def test_agent_history_endpoint_hides_storage_errors(monkeypatch):
    agent = Agent(id="history-agent", name="History Agent")
    monkeypatch.setattr(agents_api, "registry", FakeAgentRegistry(agent))
    monkeypatch.setattr(
        agents_api,
        "execution_history",
        FakeExecutionHistory(error=RuntimeError("database password=secret")),
    )

    with pytest.raises(HTTPException) as exc:
        await agents_api.get_agent_execution_history(agent.id)

    assert exc.value.status_code == 500
    assert exc.value.detail == "Agent execution history could not be retrieved"
    assert "secret" not in exc.value.detail
