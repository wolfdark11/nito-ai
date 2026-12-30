import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.services.passive_dns import collect_dns_records, resolve_host
from app.services.passive_rules import evaluate_observation
from app.models.investigation import Observation


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "passive"


class FakeResolver:
    def __init__(self, records):
        self.records = records
        self.calls = []

    def lookup(self, host):
        self.calls.append(host)
        if host in self.records:
            return self.records[host]
        raise OSError("lookup failed")


def test_collect_dns_records_uses_injected_resolver_and_caps(monkeypatch):
    monkeypatch.setenv(
        SCOPE_ENV_VAR,
        "app.example.test,www.app.example.test,cdn.app.example.test",
    )
    resolver = FakeResolver(
        {
            "app.example.test": {
                "cname_chain": ["old-site.github.io"],
                "resolution": {"status": "nxdomain", "addresses": []},
            },
            "cdn.app.example.test": {
                "cname_chain": ["cdn.cloudfront.net"],
                "resolution": {"status": "resolved", "addresses": ["203.0.113.10"]},
            },
        }
    )
    records = collect_dns_records(
        [
            "app.example.test",
            "APP.example.test",
            "cdn.app.example.test",
            "not a host",
        ],
        resolver=resolver,
    )
    assert [record["host"] for record in records] == [
        "app.example.test",
        "cdn.app.example.test",
    ]
    assert records[0]["cname_chain"] == ["old-site.github.io"]
    assert records[0]["resolution"]["status"] == "nxdomain"
    assert resolver.calls == ["app.example.test", "cdn.app.example.test"]


def test_resolve_host_handles_lookup_errors_without_network(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    resolver = FakeResolver({})
    result = resolve_host("app.example.test", resolver=resolver)
    assert result == {
        "host": "app.example.test",
        "cname_chain": [],
        "resolution": {"status": "error", "addresses": []},
    }


@pytest.mark.anyio
async def test_asset_inventory_dns_records_are_opt_in(monkeypatch):
    import socket

    from app.agents.asset_inventory import (
        AGENT_ID,
        PASSIVE_DNS_ENV_VAR,
        execute_asset_inventory,
    )
    from app.agents.registry import Agent
    from app.models.task import Task
    from app.core.scope import SCOPE_ENV_VAR as INVENTORY_SCOPE_ENV_VAR

    monkeypatch.setenv(INVENTORY_SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.delenv("NITO_SHODAN_API_KEY", raising=False)
    monkeypatch.delenv(PASSIVE_DNS_ENV_VAR, raising=False)

    def fake_getaddrinfo(host, port, family, socktype):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0))
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    task = Task(title="Inventory scoped domain", input={"target": "app.example.test"})
    disabled = await execute_asset_inventory(
        Agent(id="test", name="Test"), task
    )
    assert disabled["output"]["dns_records"] == []

    recorded = [
        {
            "host": "app.example.test",
            "cname_chain": ["old-site.github.io"],
            "resolution": {"status": "nxdomain", "addresses": []},
        }
    ]
    monkeypatch.setenv(PASSIVE_DNS_ENV_VAR, "true")
    monkeypatch.setattr(
        "app.agents.asset_inventory.collect_dns_records",
        lambda hosts: recorded,
    )
    enabled = await execute_asset_inventory(Agent(id="test", name="Test"), task)
    assert enabled["output"]["dns_records"] == recorded
    assert "enabled" in enabled["output"]["collection_limits"]["dns_cname"].lower()
    assert AGENT_ID == "nito-asset-inventory-001"


def test_dns_fixture_rule_matches_only_dangling_record(monkeypatch):
    monkeypatch.setenv(
        SCOPE_ENV_VAR,
        "app.example.test,www.app.example.test,cdn.app.example.test",
    )
    records = json.loads(
        (FIXTURE_DIR / "dns_records.json").read_text(encoding="utf-8")
    )
    matched = []
    for index, record in enumerate(records):
        observation = Observation(
            observation_id=f"obs-{index}",
            session_id="session-1",
            kind="dns_asset",
            target=record["host"],
            summary="Passive DNS asset",
            data=record,
            recorded_by="operator-1",
            created_at=datetime(2026, 12, 30, tzinfo=timezone.utc),
        )
        matched.extend(evaluate_observation(observation))
    assert [match.rule_id for match in matched] == ["dns.dangling_cname"]
    assert matched[0].citations[0].observation_id == "obs-0"
