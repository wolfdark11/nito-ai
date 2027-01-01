"""Orchestrator-facing Active Testing agent.

This agent only proposes active tests. It can create a draft test and,
when explicitly requested, move it to `pending_approval` through the
existing lifecycle method. It never approves, rejects, cancels, or runs a
test, and it cannot set approval or status fields from task input.
"""

from pydantic import ValidationError

from app.agents.registry import Agent
from app.active_testing.models import ActiveTestCreate
from app.active_testing.service import (
    ActiveTestingError,
    ActiveTestEngine,
    active_testing_engine,
)
from app.models.task import Task


AGENT_ID = "nito-active-testing-001"
AGENT_NAME = "NITO Active Testing"
AGENT_CAPABILITIES = ["active_testing", "active_test_proposal"]
ORCHESTRATOR_PRINCIPAL = f"agent:{AGENT_ID}"


class ActiveTestProposalInput(ActiveTestCreate):
    """Strict proposal input. Approval and state fields are forbidden."""

    submit_for_approval: bool = False


async def execute_active_testing(
    agent: Agent,
    task: Task,
    *,
    engine: ActiveTestEngine | None = None,
) -> dict:
    """Create an active-test proposal that always stays under human control."""
    parameters = task.input.get("parameters", task.input)
    try:
        proposal = ActiveTestProposalInput.model_validate(parameters)
    except ValidationError as exc:
        raise ValueError(
            "Active testing proposal input is invalid; status, approval, and "
            "execution fields are not accepted"
        ) from exc

    test_engine = engine or active_testing_engine
    create_data = ActiveTestCreate.model_validate(
        proposal.model_dump(exclude={"submit_for_approval"})
    )
    try:
        test = test_engine.propose_from_orchestrator(
            create_data,
            ORCHESTRATOR_PRINCIPAL,
            submit_for_approval=proposal.submit_for_approval,
        )
    except ActiveTestingError as exc:
        raise ValueError(f"Active test proposal was rejected: {exc}") from exc

    if test.status not in {"draft", "pending_approval"}:
        raise RuntimeError("Orchestrator proposal left the human-review states")

    return {
        "success": True,
        "summary": (
            f"Active test proposal created with status '{test.status}'; "
            "human review is required before approval or execution"
        ),
        "output": {
            "test_id": test.test_id,
            "session_id": test.session_id,
            "hypothesis_id": test.hypothesis_id,
            "status": test.status,
            "plan_digest": test.plan_digest,
            "approval_required": True,
            "execution_performed": False,
            "human_review_required": True,
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "integration": "orchestrator_proposal_only",
            "requested_by": ORCHESTRATOR_PRINCIPAL,
        },
    }


def register_active_testing(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Proposes bounded, non-destructive active tests for human "
                    "review. Never approves or executes a test."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_active_testing)
