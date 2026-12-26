import pytest
from datetime import datetime, timezone
from fastapi import HTTPException

from app.api import orchestrator as orchestrator_api
from app.models.run import OrchestrationRun


class FakeScheduler:
    def __init__(self, run=None):
        self.run = run
        self.requested_ids = []

    def get_run(self, run_id):
        self.requested_ids.append(run_id)
        if self.run is not None and self.run.run_id == run_id:
            return self.run
        return None


def make_run():
    now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
    return OrchestrationRun.model_validate({
        "run_id": "run-read-test",
        "session_id": "session-read-test",
        "status": "running",
        "created_at": now,
        "updated_at": now,
        "steps": [{
            "step_id": "inventory",
            "position": 0,
            "depends_on": [],
            "status": "running",
        }],
        "ready_step_ids": [],
    })


def test_get_orchestration_run_returns_persisted_progress(monkeypatch):
    run = make_run()
    scheduler = FakeScheduler(run)
    monkeypatch.setattr(orchestrator_api, "orchestration_scheduler", scheduler)

    result = orchestrator_api.get_orchestration_run(run.run_id)

    assert result.run_id == run.run_id
    assert result.steps[0].status == "running"
    assert scheduler.requested_ids == [run.run_id]


def test_get_orchestration_run_returns_404_when_missing(monkeypatch):
    scheduler = FakeScheduler()
    monkeypatch.setattr(orchestrator_api, "orchestration_scheduler", scheduler)

    with pytest.raises(HTTPException) as exc:
        orchestrator_api.get_orchestration_run("missing-run")

    assert exc.value.status_code == 404
    assert scheduler.requested_ids == ["missing-run"]
