from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api.orchestrator import (
    approve_plan,
    create_plan,
    get_plan,
    list_plans,
    validate_plan,
)
from app.models.plan import (
    ApprovalRequest,
    ExecutionPlan,
    StoredExecutionPlan,
)
from app.services.plan_store import plan_store


def make_plan(plan_id="api-plan-test", authorization_confirmed=False):
    return ExecutionPlan.model_validate({
        "plan_id": plan_id,
        "goal": "Audit the approved test environment",
        "authorized_scope": "Approved staging host and web application",
        "authorization_confirmed": authorization_confirmed,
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


@pytest.mark.anyio
async def test_approval_endpoint_records_authenticated_approval(monkeypatch):
    plan = make_plan("approved-api-plan", authorization_confirmed=True)
    expected = StoredExecutionPlan(
        plan=plan,
        status="approved",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        requires_human_approval=False,
        executable=False,
    )
    captured = {}

    def fake_approve(plan_id, approved_by, approval_note):
        captured.update(
            plan_id=plan_id,
            approved_by=approved_by,
            approval_note=approval_note,
        )
        return expected

    monkeypatch.setattr(plan_store, "approve", fake_approve)
    result = await approve_plan(
        plan.plan_id,
        ApprovalRequest(
            authorization_confirmed=True,
            approval_note="Confirmed staging ownership and scope",
        ),
        principal="test-operator",
    )

    assert result.status == "approved"
    assert result.executable is False
    assert captured["approved_by"] == "test-operator"
    assert captured["plan_id"] == plan.plan_id


@pytest.mark.anyio
async def test_approval_endpoint_rejects_unconfirmed_authorization(monkeypatch):
    def reject(*_args, **_kwargs):
        raise ValueError("Plan authorization must be explicitly confirmed")

    monkeypatch.setattr(plan_store, "approve", reject)

    with pytest.raises(HTTPException) as exc:
        await approve_plan(
            "plan-id",
            ApprovalRequest(
                authorization_confirmed=True,
                approval_note="Confirmed the requested scope",
            ),
            principal="test-operator",
        )

    assert exc.value.status_code == 409



def test_list_plans_endpoint_returns_bounded_plan_list(monkeypatch):
    plan = make_plan("listed-plan")
    stored = StoredExecutionPlan(
        plan=plan,
        status="pending_approval",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    captured = {}

    def fake_list(*, limit, offset):
        captured.update(limit=limit, offset=offset)
        return [stored]

    monkeypatch.setattr(plan_store, "list", fake_list)

    result = list_plans(limit=25, offset=50)

    assert result == [stored]
    assert captured == {"limit": 25, "offset": 50}
