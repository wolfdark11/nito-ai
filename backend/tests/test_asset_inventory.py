import socket
from types import SimpleNamespace

import pytest

from app.agents.asset_inventory import execute_asset_inventory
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
    assert result["authorized"] is True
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
async def test_asset_inventory_rejects_wildcards_and_ip_literals():
    for target in ("*.example.com", "203.0.113.10"):
        task = Task(
            title="Invalid inventory target",
            input={"target": target, "authorized_domains": [target]},
        )
        with pytest.raises(ValueError):
            await execute_asset_inventory(Agent(id="test", name="Test"), task)
