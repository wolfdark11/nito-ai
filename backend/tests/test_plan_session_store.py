import pytest

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore


def make_plan(plan_id="session-plan", authorization_confirmed=True):
    return ExecutionPlan.model_validate({
        "plan_id": plan_id,
        "goal": "Audit the approved staging environment",
        "authorized_scope": "Company-owned staging assets only",
        "authorization_confirmed": authorization_confirmed,
        "steps": [
            {
                "id": "inventory",
                "title": "Inventory approved assets",
                "action": "asset_inventory",
            },
            {
                "id": "configuration",
                "title": "Review configuration",
                "action": "configuration_audit",
                "depends_on": ["inventory"],
            },
            {
                "id": "report",
                "title": "Prepare audit report",
                "action": "report_generation",
                "depends_on": ["inventory", "configuration"],
            },
        ],
    })


@pytest.fixture
def isolated_stores(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "db_path", tmp_path / "sessions.sqlite3")
    database.initialize()
    return PlanStore(), PlanSessionStore()


def test_session_preparation_requires_plan_approval(isolated_stores):
    plan_store, session_store = isolated_stores
    plan_store.create(make_plan(authorization_confirmed=True))

    with pytest.raises(PermissionError, match="must be approved"):
        session_store.create("session-plan")


def test_session_preparation_persists_dependency_readiness(isolated_stores):
    plan_store, session_store = isolated_stores
    plan = make_plan()
    plan_store.create(plan)
    plan_store.approve(
        plan.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and authorized scope",
    )

    prepared = session_store.create(plan.plan_id)
    loaded = session_store.get(prepared.session_id)

    assert prepared.status == "prepared"
    assert prepared.execution_started is False
    assert prepared.ready_step_ids == ["inventory"]
    assert [step.status for step in prepared.steps] == [
        "ready",
        "blocked",
        "blocked",
    ]
    assert loaded == prepared
    assert session_store.list(limit=10) == [prepared]

    with pytest.raises(ValueError, match="limit must be between 1 and 100"):
        session_store.list(limit=0)
    with pytest.raises(ValueError, match="offset must be between 0 and 10000"):
        session_store.list(offset=10001)


def test_session_preparation_rejects_unknown_plan(isolated_stores):
    _, session_store = isolated_stores

    with pytest.raises(LookupError, match="not found"):
        session_store.create("unknown-plan")
