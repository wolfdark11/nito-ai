import pytest
from fastapi import HTTPException

from app.api import orchestrator as orchestrator_api
from app.models.task import Task
from app.services.orchestrator import OrchestrationError


class FakeOrchestrator:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.dispatched = []

    async def dispatch(self, data):
        self.dispatched.append(data)
        if self.error:
            raise self.error
        return self.result


@pytest.mark.anyio
async def test_orchestrator_api_returns_dispatched_task(monkeypatch):
    task = Task(id="api-dispatch-task", title="API dispatch test", status="queued")
    service = FakeOrchestrator(result=task)
    monkeypatch.setattr(orchestrator_api, "orchestrator", service)
    data = orchestrator_api.TaskCreate(title="API dispatch test")

    response = await orchestrator_api.dispatch_task(data)

    assert response.id == task.id
    assert len(service.dispatched) == 1
    assert service.dispatched[0] is data


@pytest.mark.anyio
async def test_orchestrator_api_maps_routing_conflicts_to_409(monkeypatch):
    service = FakeOrchestrator(error=OrchestrationError("No eligible agent"))
    monkeypatch.setattr(orchestrator_api, "orchestrator", service)
    data = orchestrator_api.TaskCreate(title="Conflict dispatch test")

    with pytest.raises(HTTPException) as error:
        await orchestrator_api.dispatch_task(data)

    assert error.value.status_code == 409
    assert error.value.detail == "No eligible agent"


@pytest.mark.anyio
async def test_orchestrator_api_maps_invalid_dispatch_to_400(monkeypatch):
    service = FakeOrchestrator(error=ValueError("Invalid dispatch data"))
    monkeypatch.setattr(orchestrator_api, "orchestrator", service)
    data = orchestrator_api.TaskCreate(title="Invalid dispatch test")

    with pytest.raises(HTTPException) as error:
        await orchestrator_api.dispatch_task(data)

    assert error.value.status_code == 400
    assert error.value.detail == "Invalid dispatch data"



def test_list_plan_sessions_endpoint_returns_persisted_sessions(monkeypatch):
    sessions = [{"session_id": "session-1", "plan_id": "plan-1"}]

    class FakeSessionStore:
        def list(self, *, limit=50, offset=0):
            assert limit == 10
            assert offset == 0
            return sessions

    monkeypatch.setattr(
        orchestrator_api,
        "plan_session_store",
        FakeSessionStore(),
    )

    result = orchestrator_api.list_plan_sessions(
        limit=10,
        offset=0,
        principal="operator",
    )

    assert result == sessions


def test_list_plan_sessions_endpoint_maps_invalid_bounds_to_422(monkeypatch):
    class FakeSessionStore:
        def list(self, *, limit=50, offset=0):
            raise ValueError("Session list limit must be between 1 and 100")

    monkeypatch.setattr(
        orchestrator_api,
        "plan_session_store",
        FakeSessionStore(),
    )

    with pytest.raises(HTTPException) as error:
        orchestrator_api.list_plan_sessions(
            limit=0,
            offset=0,
            principal="operator",
        )

    assert error.value.status_code == 422
    assert error.value.detail == "Session list limit must be between 1 and 100"
