import socket

import pytest

from app.agents.asset_inventory import (
    AGENT_ID,
    SCOPE_ENV_VAR,
    execute_asset_inventory,
    register_asset_inventory,
)
from app.agents.registry import Agent
from app.models.execution import ExecutionResult
from app.models.task import Task


@pytest.mark.anyio
async def test_asset_inventory_resolves_only_server_scoped_domain(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com, example.org")
    monkeypatch.delenv("NITO_SHODAN_API_KEY", raising=False)

    def fake_getaddrinfo(host, port, family, socktype):
        assert host == "example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    task = Task(title="Inventory scoped domain", input={"target": "EXAMPLE.COM."})
    result = await execute_asset_inventory(Agent(id="test", name="Test"), task)
    validated_result = ExecutionResult.model_validate(result)

    assert validated_result.success is True
    assert result["success"] is True
    assert result["output"]["target"] == "example.com"
    assert result["metadata"]["scope_enforced"] is True
    assert result["metadata"]["scope_source"] == "server_configuration"
    assert result["output"]["addresses"] == ["203.0.113.10"]
    assert result["output"]["inventory_type"] == "combined_passive_asset_inventory"


@pytest.mark.anyio
async def test_asset_inventory_rejects_domain_outside_server_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    def should_not_resolve(*args, **kwargs):
        raise AssertionError("DNS lookup must not happen for an out-of-scope domain")

    monkeypatch.setattr(socket, "getaddrinfo", should_not_resolve)
    task = Task(title="Out-of-scope inventory", input={"target": "other.example"})
    with pytest.raises(ValueError, match="server-configured"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_requires_server_scope_configuration(monkeypatch):
    monkeypatch.delenv(SCOPE_ENV_VAR, raising=False)
    task = Task(title="Inventory without server scope", input={"target": "example.com"})
    with pytest.raises(ValueError, match="not configured"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_rejects_task_supplied_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    task = Task(
        title="Caller supplied scope",
        input={"target": "example.com", "authorized_domains": ["example.com"]},
    )
    with pytest.raises(ValueError, match="not accepted"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_rejects_invalid_domain_forms(monkeypatch):
    for target in (
        "*.example.com",
        "203.0.113.10",
        "127.1",
        "0177.0.0.1",
        "0x7f.0.0.1",
        "example.com..",
        ".example.com",
    ):
        monkeypatch.setenv(SCOPE_ENV_VAR, target)
        task = Task(title="Invalid inventory target", input={"target": target})
        with pytest.raises(ValueError):
            await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_normalizes_idna_server_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "xn--bcher-kva.example")
    monkeypatch.delenv("NITO_SHODAN_API_KEY", raising=False)
    resolved = []

    def fake_getaddrinfo(host, port, family, socktype):
        resolved.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.20", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    task = Task(title="Internationalized domain", input={"target": "bücher.example"})
    result = await execute_asset_inventory(Agent(id="test", name="Test"), task)

    assert resolved == ["xn--bcher-kva.example"]
    assert result["output"]["target"] == "xn--bcher-kva.example"


def test_asset_inventory_registration_is_safe_to_repeat():
    class FakeRegistry:
        def __init__(self, agent=None):
            self.agent = agent
            self.register_calls = 0
            self.update_calls = 0

        def get(self, agent_id):
            assert agent_id == AGENT_ID
            return self.agent

        def register(self, agent):
            self.register_calls += 1
            self.agent = agent

        def update_capabilities(self, agent_id, capabilities):
            assert agent_id == AGENT_ID
            self.update_calls += 1
            self.agent = self.agent.model_copy(update={"capabilities": capabilities})
            return self.agent

    class FakeExecutionEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeExecutionEngine()

    register_asset_inventory(registry, engine)
    register_asset_inventory(registry, engine)

    assert registry.register_calls == 1
    assert registry.agent.id == AGENT_ID
    assert registry.agent.capabilities == [
        "asset_inventory",
        "passive_dns",
        "passive_subdomain_discovery",
        "passive_service_inventory",
        "technology_fingerprinting",
        "cloud_asset_hints",
    ]
    assert registry.update_calls == 0
    assert engine.executors[AGENT_ID] is execute_asset_inventory

    legacy_registry = FakeRegistry(
        Agent(id=AGENT_ID, name="NITO Asset Inventory", capabilities=[])
    )
    legacy_engine = FakeExecutionEngine()
    register_asset_inventory(legacy_registry, legacy_engine)

    assert legacy_registry.register_calls == 0
    assert legacy_registry.update_calls == 1
    assert legacy_registry.agent.capabilities == [
        "asset_inventory",
        "passive_dns",
        "passive_subdomain_discovery",
        "passive_service_inventory",
        "technology_fingerprinting",
        "cloud_asset_hints",
    ]


@pytest.mark.anyio
async def test_asset_inventory_bounds_server_scope_configuration(monkeypatch):
    monkeypatch.setenv(
        SCOPE_ENV_VAR,
        ",".join(f"host-{index}.example.com" for index in range(101)),
    )
    task = Task(title="Oversized server scope", input={"target": "example.com"})
    with pytest.raises(ValueError, match="cannot exceed 100"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)

    monkeypatch.setenv(SCOPE_ENV_VAR, "a" * 300)
    task = Task(title="Oversized configured domain", input={"target": "example.com"})
    with pytest.raises(ValueError, match="maximum supported length"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_rejects_empty_server_scope_entries(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com,,example.org")
    task = Task(title="Malformed server scope", input={"target": "example.com"})
    with pytest.raises(ValueError, match="empty domain"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)



@pytest.mark.anyio
async def test_asset_inventory_reads_target_from_materialized_plan_parameters(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.delenv("NITO_SHODAN_API_KEY", raising=False)

    def fake_getaddrinfo(host, port, family, socktype):
        assert host == "example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.30", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    task = Task(
        title="Plan materialized asset inventory",
        input={
            "action": "asset_inventory",
            "required_capabilities": ["asset_inventory"],
            "parameters": {"target": "example.com"},
        },
    )

    result = await execute_asset_inventory(Agent(id="test", name="Test"), task)

    assert result["output"]["target"] == "example.com"
    assert result["output"]["addresses"] == ["203.0.113.30"]


@pytest.mark.anyio
async def test_asset_inventory_rejects_scope_expansion_inside_plan_parameters(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    task = Task(
        title="Plan supplied scope",
        input={
            "parameters": {
                "target": "example.com",
                "authorized_domains": ["example.com", "outside.example"],
            }
        },
    )

    with pytest.raises(ValueError, match="not accepted"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)
