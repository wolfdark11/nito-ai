import socket

import pytest

from app.agents.asset_inventory import (
    AGENT_ID,
    execute_asset_inventory,
    register_asset_inventory,
)
from app.agents.registry import Agent
from app.models.task import Task


@pytest.mark.anyio
async def test_asset_inventory_resolves_only_authorized_domain(monkeypatch):
    def fake_getaddrinfo(host, port, family, socktype):
        assert host == "example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    task = Task(
        title="Inventory authorized domain",
        input={"target": "EXAMPLE.COM.", "authorized_domains": ["example.com"]},
    )
    result = await execute_asset_inventory(Agent(id="test", name="Test"), task)
    assert result["target"] == "example.com"
    assert result["scope_match"] is True
    assert result["authorization_verified"] is False
    assert result["addresses"] == ["203.0.113.10"]
    assert result["inventory_type"] == "passive_dns"


@pytest.mark.anyio
async def test_asset_inventory_rejects_out_of_scope_target(monkeypatch):
    def should_not_resolve(*args, **kwargs):
        raise AssertionError("DNS lookup must not happen for an out-of-scope target")

    monkeypatch.setattr(socket, "getaddrinfo", should_not_resolve)
    task = Task(
        title="Inventory out-of-scope domain",
        input={"target": "other.example", "authorized_domains": ["example.com"]},
    )
    with pytest.raises(ValueError, match="outside"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_requires_explicit_scope():
    task = Task(title="Inventory without scope", input={"target": "example.com"})
    with pytest.raises(ValueError, match="authorized_domains"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_rejects_invalid_domain_forms():
    for target in ("*.example.com", "203.0.113.10", "example.com..", ".example.com"):
        task = Task(
            title="Invalid inventory target",
            input={"target": target, "authorized_domains": [target]},
        )
        with pytest.raises(ValueError):
            await execute_asset_inventory(Agent(id="test", name="Test"), task)


@pytest.mark.anyio
async def test_asset_inventory_normalizes_idna_scope(monkeypatch):
    resolved = []

    def fake_getaddrinfo(host, port, family, socktype):
        resolved.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.20", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    task = Task(
        title="Inventory internationalized domain",
        input={"target": "bücher.example", "authorized_domains": ["xn--bcher-kva.example"]},
    )
    result = await execute_asset_inventory(Agent(id="test", name="Test"), task)
    assert resolved == ["xn--bcher-kva.example"]
    assert result["target"] == "xn--bcher-kva.example"


def test_asset_inventory_registration_is_safe_to_repeat():
    class FakeRegistry:
        def __init__(self):
            self.agent = None
            self.register_calls = 0

        def get(self, agent_id):
            assert agent_id == AGENT_ID
            return self.agent

        def register(self, agent):
            self.register_calls += 1
            self.agent = agent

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
    assert engine.executors[AGENT_ID] is execute_asset_inventory


@pytest.mark.anyio
async def test_asset_inventory_bounds_authorization_input():
    task = Task(
        title="Inventory oversized scope",
        input={
            "target": "example.com",
            "authorized_domains": [f"host-{index}.example.com" for index in range(101)],
        },
    )
    with pytest.raises(ValueError, match="between 1 and 100"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)

    task = Task(
        title="Inventory oversized domain",
        input={"target": "a" * 300, "authorized_domains": ["a" * 300]},
    )
    with pytest.raises(ValueError, match="maximum supported length"):
        await execute_asset_inventory(Agent(id="test", name="Test"), task)
