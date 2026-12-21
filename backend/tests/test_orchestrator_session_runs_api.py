from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api import orchestrator as orchestrator_api
from app.models.run import OrchestrationRun


class FakeSessionStore:
    def __init__(self, session_ids):
        self.session_ids = set(session_ids)

    def get(self, session_id):
        return object() if session_id in self.session_ids else None


class FakeRunScheduler:
    def __init__(self, runs=None):
        self.runs = runs or []
        self.calls = []

    def list_runs_for_session(self, session_id, *, limit=50, offset=0):
        self.calls.append((session_id, limit, offset))
        return self.runs


def make_run():
    now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
    return OrchestrationRun(
        run_id="session-run-list-item",
        session_id="session-run-list",
        status="ready",
        created_at=now,
        updated_at=now,
        steps=[],
        ready_step_ids=[],
    )


def test_list_session_runs_returns_persisted_runs(monkeypatch):
    run = make_run()
    scheduler = FakeRunScheduler([run])
    monkeypatch.setattr(orchestrator_api, "orchestration_scheduler", scheduler)
    monkeypatch.setattr(
        orchestrator_api,
        "plan_session_store",
        FakeSessionStore(["session-run-list"]),
    )

    result = orchestrator_api.list_session_runs("session-run-list", limit=20, offset=40)

    assert result == [run]
    assert scheduler.calls == [("session-run-list", 20, 40)]


def test_list_session_runs_returns_404_for_unknown_session(monkeypatch):
    scheduler = FakeRunScheduler()
    monkeypatch.setattr(orchestrator_api, "orchestration_scheduler", scheduler)
    monkeypatch.setattr(
        orchestrator_api,
        "plan_session_store",
        FakeSessionStore([]),
    )

    with pytest.raises(HTTPException) as exc:
        orchestrator_api.list_session_runs("missing-session")

    assert exc.value.status_code == 404
    assert scheduler.calls == []
