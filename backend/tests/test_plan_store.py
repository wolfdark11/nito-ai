import pytest

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.services.plan_store import PlanStore


def make_plan(plan_id="plan-persist-test"):
    return ExecutionPlan.model_validate({
        "plan_id": plan_id,
        "goal": "Audit the approved staging environment",
        "authorized_scope": "Company-owned staging assets only",
        "steps": [
            {
                "id": "inventory",
                "title": "Inventory approved assets",
                "action": "asset_inventory",
            }
        ],
    })


@pytest.fixture
def isolated_plan_store(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "db_path", tmp_path / "plans.sqlite3")
    database.initialize()
    return PlanStore()


def test_plan_store_persists_plan_as_pending_approval(isolated_plan_store):
    plan = make_plan()

    created = isolated_plan_store.create(plan)
    loaded = isolated_plan_store.get(plan.plan_id)

    assert created.status == "pending_approval"
    assert created.requires_human_approval is True
    assert created.executable is False
    assert loaded == created
    assert loaded.plan.goal == plan.goal


def test_plan_store_rejects_duplicate_plan_ids(isolated_plan_store):
    plan = make_plan()
    isolated_plan_store.create(plan)

    with pytest.raises(ValueError, match="already exists"):
        isolated_plan_store.create(plan)


def test_plan_store_returns_none_for_unknown_plan(isolated_plan_store):
    assert isolated_plan_store.get("missing-plan") is None
