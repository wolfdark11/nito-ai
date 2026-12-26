import pytest

from app.agents.registry import Agent, registry
from app.executors.bootstrap import (
    register_configured_test_executors,
    unregister_configured_test_executors,
)
from app.executors.registry import executor_registry
from app.executors.test_executor import execute_test_task


@pytest.fixture
def bootstrap_agent():
    agent_id = "nito-bootstrap-test-agent"
    registry.register(Agent(id=agent_id, name="NITO Bootstrap Test Agent"))
    yield agent_id
    executor_registry.unregister(agent_id)
    with registry._connect() as conn:
        conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


def test_test_executor_is_disabled_without_explicit_agent_ids(monkeypatch):
    agent_id = "nito-bootstrap-unconfigured-agent"
    monkeypatch.setenv("NITO_ENVIRONMENT", "development")
    monkeypatch.delenv("NITO_TEST_EXECUTOR_AGENT_IDS", raising=False)

    assert register_configured_test_executors() == []
    assert executor_registry.get(agent_id) is None


def test_test_executor_requires_development_environment(monkeypatch, bootstrap_agent):
    monkeypatch.setenv("NITO_ENVIRONMENT", "production")
    monkeypatch.setenv("NITO_TEST_EXECUTOR_AGENT_IDS", bootstrap_agent)

    with pytest.raises(RuntimeError, match="NITO_ENVIRONMENT=development"):
        register_configured_test_executors()

    assert executor_registry.get(bootstrap_agent) is None


def test_test_executor_registers_only_explicit_existing_agents(
    monkeypatch, bootstrap_agent
):
    monkeypatch.setenv("NITO_ENVIRONMENT", "development")
    monkeypatch.setenv("NITO_TEST_EXECUTOR_AGENT_IDS", bootstrap_agent)

    registered = register_configured_test_executors()

    assert registered == [bootstrap_agent]
    assert executor_registry.get(bootstrap_agent) is execute_test_task

    unregister_configured_test_executors(registered)
    assert executor_registry.get(bootstrap_agent) is None


def test_missing_agent_prevents_partial_registration(monkeypatch, bootstrap_agent):
    monkeypatch.setenv("NITO_ENVIRONMENT", "development")
    monkeypatch.setenv(
        "NITO_TEST_EXECUTOR_AGENT_IDS",
        f"{bootstrap_agent},nito-missing-bootstrap-agent",
    )

    with pytest.raises(ValueError, match="do not exist"):
        register_configured_test_executors()

    assert executor_registry.get(bootstrap_agent) is None


def test_duplicate_agent_ids_are_rejected(monkeypatch, bootstrap_agent):
    monkeypatch.setenv("NITO_ENVIRONMENT", "development")
    monkeypatch.setenv(
        "NITO_TEST_EXECUTOR_AGENT_IDS",
        f"{bootstrap_agent},{bootstrap_agent}",
    )

    with pytest.raises(ValueError, match="duplicate"):
        register_configured_test_executors()

    assert executor_registry.get(bootstrap_agent) is None


def test_existing_executor_is_not_overwritten(monkeypatch, bootstrap_agent):
    async def existing_executor(agent, task):
        return {"success": True}

    executor_registry.register(bootstrap_agent, existing_executor)
    monkeypatch.setenv("NITO_ENVIRONMENT", "development")
    monkeypatch.setenv("NITO_TEST_EXECUTOR_AGENT_IDS", bootstrap_agent)

    with pytest.raises(ValueError, match="already registered"):
        register_configured_test_executors()

    assert executor_registry.get(bootstrap_agent) is existing_executor


@pytest.mark.anyio
async def test_application_lifespan_registers_and_cleans_up_test_executor(
    monkeypatch, bootstrap_agent
):
    from app import main

    observed = {}

    async def fake_start():
        observed["executor_at_start"] = executor_registry.get(bootstrap_agent)

    async def fake_stop():
        observed["stop_called"] = True

    monkeypatch.setattr(main.execution_engine, "start", fake_start)
    monkeypatch.setattr(main.execution_engine, "stop", fake_stop)
    monkeypatch.setenv("NITO_ENVIRONMENT", "development")
    monkeypatch.setenv("NITO_TEST_EXECUTOR_AGENT_IDS", bootstrap_agent)

    async with main.app.router.lifespan_context(main.app):
        assert executor_registry.get(bootstrap_agent) is execute_test_task

    assert observed["executor_at_start"] is execute_test_task
    assert observed["stop_called"] is True
    assert executor_registry.get(bootstrap_agent) is None
