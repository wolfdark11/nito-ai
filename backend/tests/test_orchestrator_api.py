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
