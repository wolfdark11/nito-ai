from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api.orchestrator import create_plan, get_plan, validate_plan
from app.models.plan import ExecutionPlan, StoredExecutionPlan
from app.services.plan_store import plan_store


def make_plan(plan_id="api-plan-test"):
    return ExecutionPlan.model_validate({
        "plan_id": plan_id,
        "goal": "Audit the approved test environment",
        "authorized_scope": "Approved staging host and web application",
        "steps": [
            {
                "id": "inventory",
                "title": "Inventory approved assets",
                "action": "asset_inventory",
            },
            {
                "id": "web_audit",
                "title": "Review web configuration",
                "action": "web_application_audit",
                "depends_on": ["inventory"],
            },
        ],
    })


@pytest.mark.anyio
async def test_plan_validation_endpoint_returns_order_without_execution():
    result = await validate_plan(make_plan("validation-only-plan"))

    assert result.valid is True
    assert result.execution_order == ["inventory", "web_audit"]
    assert result.requires_human_approval is True
    assert result.executable is False


@pytest.mark.anyio
async def test_plan_creation_persists_pending_approval(monkeypatch):
    plan = make_plan()
    captured = {}

    def fake_create(value):
        captured["plan"] = value
        return StoredExecutionPlan(
            plan=value,
            status="pending_approval",
            created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )

    monkeypatch.setattr(plan_store, "create", fake_create)
    result = await create_plan(plan)

    assert captured["plan"] is plan
    assert result.status == "pending_approval"
    assert result.requires_human_approval is True
    assert result.executable is False


@pytest.mark.anyio
async def test_plan_creation_rejects_duplicate_id(monkeypatch):
    def duplicate(_plan):
        raise ValueError("Plan ID already exists")

    monkeypatch.setattr(plan_store, "create", duplicate)

    with pytest.raises(HTTPException) as exc:
        await create_plan(make_plan())

    assert exc.value.status_code == 409


@pytest.mark.anyio
async def test_get_plan_returns_404_when_missing(monkeypatch):
    monkeypatch.setattr(plan_store, "get", lambda _plan_id: None)

    with pytest.raises(HTTPException) as exc:
        await get_plan("missing")

    assert exc.value.status_code == 404
