import pytest
from concurrent.futures import ThreadPoolExecutor

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore


def make_plan():
    return ExecutionPlan.model_validate({
        "plan_id": "scheduler-plan",
        "goal": "Audit the approved staging environment",
        "authorized_scope": "Company-owned staging assets only",
        "authorization_confirmed": True,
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
def prepared_run(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "db_path", tmp_path / "scheduler.sqlite3")
    database.initialize()
    plans = PlanStore()
    sessions = PlanSessionStore()
    scheduler = OrchestrationScheduler()

    plan = make_plan()
    plans.create(plan)
    plans.approve(
        plan.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and authorized scope",
    )
    session = sessions.create(plan.plan_id)
    run = scheduler.create_run(session.session_id)
    return scheduler, run


def test_run_starts_with_only_dependency_free_steps_ready(prepared_run):
    _, run = prepared_run

    assert run.status == "ready"
    assert run.ready_step_ids == ["inventory"]
    assert [step.status for step in run.steps] == [
        "ready",
        "blocked",
        "blocked",
    ]


def test_scheduler_claims_one_ready_step_at_a_time(prepared_run):
    scheduler, run = prepared_run

    first = scheduler.claim_next_ready_step(run.run_id)
    second = scheduler.claim_next_ready_step(run.run_id)

    assert first.step_id == "inventory"
    assert first.status == "running"
    assert second is None


def test_scheduler_unlocks_dependents_only_after_completion(prepared_run):
    scheduler, run = prepared_run

    step = scheduler.claim_next_ready_step(run.run_id)
    after_inventory = scheduler.complete_step(run.run_id, step.step_id)

    assert after_inventory.ready_step_ids == ["configuration"]

    step = scheduler.claim_next_ready_step(run.run_id)
    after_configuration = scheduler.complete_step(run.run_id, step.step_id)

    assert after_configuration.ready_step_ids == ["report"]

    step = scheduler.claim_next_ready_step(run.run_id)
    completed = scheduler.complete_step(run.run_id, step.step_id)

    assert completed.status == "completed"
    assert completed.ready_step_ids == []


def test_scheduler_failure_skips_remaining_steps(prepared_run):
    scheduler, run = prepared_run

    step = scheduler.claim_next_ready_step(run.run_id)
    failed = scheduler.fail_step(run.run_id, step.step_id, "Inventory failed")

    assert failed.status == "failed"
    assert [item.status for item in failed.steps] == [
        "failed",
        "skipped",
        "skipped",
    ]


def test_scheduler_rejects_completing_non_running_step(prepared_run):
    scheduler, run = prepared_run

    with pytest.raises(ValueError, match="running step"):
        scheduler.complete_step(run.run_id, "configuration")



def test_scheduler_lists_recent_runs_for_session(prepared_run):
    scheduler, first_run = prepared_run
    second_run = scheduler.create_run(first_run.session_id)

    runs = scheduler.list_runs_for_session(first_run.session_id)
    limited = scheduler.list_runs_for_session(first_run.session_id, limit=1)
    second_page = scheduler.list_runs_for_session(first_run.session_id, limit=1, offset=1)

    assert {run.run_id for run in runs} == {
        first_run.run_id,
        second_run.run_id,
    }
    assert len(limited) == 1
    assert len(second_page) == 1
    assert limited[0].run_id != second_page[0].run_id
    assert all(run.session_id == first_run.session_id for run in runs)


def test_scheduler_rejects_invalid_run_list_limit(prepared_run):
    scheduler, run = prepared_run

    with pytest.raises(ValueError, match="between 1 and 100"):
        scheduler.list_runs_for_session(run.session_id, limit=101)



def test_scheduler_rejects_invalid_run_list_offset(prepared_run):
    scheduler, run = prepared_run

    with pytest.raises(ValueError, match="between 0 and 10000"):
        scheduler.list_runs_for_session(run.session_id, offset=10001)



def test_scheduler_sanitizes_and_bounds_step_errors(prepared_run):
    scheduler, run = prepared_run
    step = scheduler.claim_next_ready_step(run.run_id)
    error = "Executor failed api_key=private-value " + ("x" * 3000)

    failed = scheduler.fail_step(run.run_id, step.step_id, error)
    loaded = scheduler.get_run(run.run_id)
    persisted_error = loaded.steps[0].error

    assert failed.status == "failed"
    assert "private-value" not in persisted_error
    assert "[REDACTED]" in persisted_error
    assert len(persisted_error) <= 2000



def test_concurrent_run_step_completion_and_failure_allow_one_winner(prepared_run):
    scheduler, run = prepared_run
    step = scheduler.claim_next_ready_step(run.run_id)

    def complete():
        try:
            scheduler.complete_step(run.run_id, step.step_id)
            return "success"
        except ValueError:
            return "conflict"

    def fail():
        try:
            scheduler.fail_step(run.run_id, step.step_id, "Concurrent failure")
            return "success"
        except ValueError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda fn: fn(), [complete, fail]))

    assert sorted(outcomes) == ["conflict", "success"]
    final_run = scheduler.get_run(run.run_id)
    final_step = next(item for item in final_run.steps if item.step_id == step.step_id)
    assert final_step.status in {"completed", "failed"}
    if final_step.status == "failed":
        assert final_run.status == "failed"


def test_scheduler_rejects_step_changes_after_run_is_completed(prepared_run):
    scheduler, run = prepared_run

    while True:
        step = scheduler.claim_next_ready_step(run.run_id)
        if step is None:
            break
        run = scheduler.complete_step(run.run_id, step.step_id)

    assert run.status == "completed"
    assert scheduler.claim_next_ready_step(run.run_id) is None

    with pytest.raises(ValueError, match="run is not active"):
        scheduler.complete_step(run.run_id, "report")

    with pytest.raises(ValueError, match="run is not active"):
        scheduler.fail_step(run.run_id, "report", "late failure")
