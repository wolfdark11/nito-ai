from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api.orchestrator import create_plan_session, get_plan_session
from app.models.session import PreparedPlanSession, PreparedSessionStep
from app.services.plan_session_store import plan_session_store


@pytest.mark.anyio
async def test_session_creation_requires_an_approved_plan(monkeypatch):
    def reject(_plan_id):
        raise PermissionError("Plan must be approved before session preparation")

    monkeypatch.setattr(plan_session_store, "create", reject)

    with pytest.raises(HTTPException) as exc:
        await create_plan_session("plan-id", principal="operator")

    assert exc.value.status_code == 403


@pytest.mark.anyio
async def test_session_creation_returns_prepared_non_executing_session(monkeypatch):
    expected = PreparedPlanSession(
        session_id="session-1",
        plan_id="plan-1",
        status="prepared",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        steps=[
            PreparedSessionStep(
                step_id="inventory",
                title="Inventory assets",
                action="asset_inventory",
                depends_on=[],
                status="ready",
            )
        ],
        ready_step_ids=["inventory"],
        execution_started=False,
    )
    captured = {}

    def fake_create(plan_id):
        captured["plan_id"] = plan_id
        return expected

    monkeypatch.setattr(plan_session_store, "create", fake_create)
    result = await create_plan_session("plan-1", principal="operator")

    assert result == expected
    assert result.execution_started is False
    assert captured["plan_id"] == "plan-1"


@pytest.mark.anyio
async def test_get_session_returns_404_when_missing(monkeypatch):
    monkeypatch.setattr(plan_session_store, "get", lambda _session_id: None)

    with pytest.raises(HTTPException) as exc:
        await get_plan_session("missing", principal="operator")

    assert exc.value.status_code == 404
