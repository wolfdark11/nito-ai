import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.services.plan_store import PlanStore


def make_plan(plan_id="plan-persist-test", authorization_confirmed=False):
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


def test_plan_store_requires_explicit_authorization_before_approval(isolated_plan_store):
    plan = make_plan(authorization_confirmed=False)
    isolated_plan_store.create(plan)

    with pytest.raises(ValueError, match="explicitly confirmed"):
        isolated_plan_store.approve(
            plan.plan_id,
            approved_by="test-operator",
            approval_note="Reviewed the declared scope",
        )


def test_plan_store_records_approval_and_keeps_plan_non_executable(isolated_plan_store):
    plan = make_plan(authorization_confirmed=True)
    isolated_plan_store.create(plan)

    approved = isolated_plan_store.approve(
        plan.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and approved scope",
    )

    assert approved.status == "approved"
    assert approved.requires_human_approval is False
    assert approved.executable is False
    assert approved.approval.approved_by == "test-operator"
    assert approved.approval.approval_note == "Reviewed ownership and approved scope"


def test_plan_approval_audit_record_cannot_be_modified(isolated_plan_store):
    plan = make_plan(authorization_confirmed=True)
    isolated_plan_store.create(plan)
    isolated_plan_store.approve(
        plan.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and approved scope",
    )

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with database.connect() as conn:
            conn.execute(
                "UPDATE plan_approvals SET approval_note = ? WHERE plan_id = ?",
                ("tampered", plan.plan_id),
            )



def test_plan_store_lists_recent_plans_with_approval_state(isolated_plan_store):
    pending = make_plan(plan_id="pending-list-plan")
    approved = make_plan(
        plan_id="approved-list-plan",
        authorization_confirmed=True,
    )
    isolated_plan_store.create(pending)
    isolated_plan_store.create(approved)
    isolated_plan_store.approve(
        approved.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and authorized scope",
    )

    plans = isolated_plan_store.list()
    limited = isolated_plan_store.list(limit=1)
    second_page = isolated_plan_store.list(limit=1, offset=1)

    assert {item.plan.plan_id for item in plans} == {
        pending.plan_id,
        approved.plan_id,
    }
    assert {item.status for item in plans} == {"pending_approval", "approved"}
    assert len(limited) == 1
    assert len(second_page) == 1
    assert limited[0].plan.plan_id != second_page[0].plan.plan_id


def test_plan_store_rejects_invalid_list_limit(isolated_plan_store):
    with pytest.raises(ValueError, match="between 1 and 100"):
        isolated_plan_store.list(limit=101)



def test_plan_store_rejects_invalid_list_offset(isolated_plan_store):
    with pytest.raises(ValueError, match="between 0 and 10000"):
        isolated_plan_store.list(offset=10001)



def test_concurrent_plan_approval_creates_one_immutable_record(isolated_plan_store):
    plan = make_plan(
        plan_id="concurrent-approval-plan",
        authorization_confirmed=True,
    )
    isolated_plan_store.create(plan)

    def approve():
        try:
            isolated_plan_store.approve(
                plan.plan_id,
                approved_by="test-operator",
                approval_note="Confirmed ownership and authorized scope",
            )
            return "success"
        except ValueError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: approve(), range(2)))

    assert sorted(outcomes) == ["conflict", "success"]
    stored = isolated_plan_store.get(plan.plan_id)
    assert stored.status == "approved"
    with database.connect() as conn:
        count = conn.execute(
            "SELECT COUNT(*) AS count FROM plan_approvals WHERE plan_id = ?",
            (plan.plan_id,),
        ).fetchone()["count"]
    assert count == 1
