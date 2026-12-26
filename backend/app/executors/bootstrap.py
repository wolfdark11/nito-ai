import os
from collections.abc import Iterable

from app.agents.registry import registry
from app.executors.registry import executor_registry
from app.executors.test_executor import execute_test_task


def register_configured_test_executors() -> list[str]:
    """
    Register the no-op test executor only for explicitly named development agents.

    Production deployments must not enable this executor: it reports a simulated
    success and performs no inventory or security audit.
    """
    configured_ids = os.getenv("NITO_TEST_EXECUTOR_AGENT_IDS", "").strip()
    if not configured_ids:
        return []

    environment = os.getenv("NITO_ENVIRONMENT", "").strip().casefold()
    if environment != "development":
        raise RuntimeError(
            "NITO_TEST_EXECUTOR_AGENT_IDS requires NITO_ENVIRONMENT=development"
        )

    agent_ids = [item.strip() for item in configured_ids.split(",") if item.strip()]
    if not agent_ids:
        return []
    if len(agent_ids) != len(set(agent_ids)):
        raise ValueError("NITO_TEST_EXECUTOR_AGENT_IDS contains duplicate agent IDs")

    missing_ids = [
        agent_id for agent_id in agent_ids if registry.get(agent_id) is None
    ]
    if missing_ids:
        raise ValueError(
            "Configured test executor agents do not exist: "
            + ", ".join(missing_ids)
        )

    already_registered = [
        agent_id for agent_id in agent_ids
        if executor_registry.get(agent_id) is not None
    ]
    if already_registered:
        raise ValueError(
            "An executor is already registered for: "
            + ", ".join(already_registered)
        )

    for agent_id in agent_ids:
        executor_registry.register(agent_id, execute_test_task)

    return agent_ids


def unregister_configured_test_executors(agent_ids: Iterable[str]) -> None:
    """Remove only the development test executors registered by this bootstrap."""
    for agent_id in agent_ids:
        executor_registry.unregister(agent_id)
