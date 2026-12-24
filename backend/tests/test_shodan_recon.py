import json
from io import BytesIO

import pytest

from app.agents.registry import Agent
from app.agents.shodan_recon import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    execute_shodan_recon,
    register_shodan_recon,
)
from app.core.scope import SCOPE_ENV_VAR
from app.models.task import Task
from app.services import shodan_client


@pytest.mark.anyio
async def test_shodan_search_returns_only_in_scope_indexed_assets(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setenv(shodan_client.SHODAN_API_KEY_ENV, "test-key")
    payload = {
        "total": 2,
        "matches": [
            {
                "ip_str": "203.0.113.10",
                "port": 443,
                "transport": "tcp",
                "product": "nginx",
                "version": "1.25",
                "org": "Example AWS account",
                "hostnames": ["www.example.com", "outside.test"],
                "domains": ["example.com"],
                "timestamp": "2026-12-24T00:00:00.000000",
                "http": {"server": "nginx", "title": "Example", "html": "x" * 1000},
                "ssl": {"cert": {"subject": {"CN": "www.example.com"}}},
            },
            {
                "ip_str": "203.0.113.11",
                "port": 80,
                "hostnames": ["attacker.test"],
                "domains": ["attacker.test"],
            },
        ],
    }

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit):
            assert limit > 0
            return json.dumps(payload).encode()

    def fake_urlopen(request, timeout):
        assert "hostname%3Aexample.com" in request.full_url
        assert timeout == shodan_client.SHODAN_TIMEOUT_SECONDS
        return FakeResponse()

    monkeypatch.setattr(shodan_client, "urlopen", fake_urlopen)
    result = await shodan_client.search_shodan_for_domain("EXAMPLE.COM.")

    assert result["configured"] is True
    assert result["subdomains"] == ["www.example.com"]
    assert result["returned_matches"] == 1
    assert result["services"][0]["port"] == 443
    assert result["services"][0]["http"]["html"] == "x" * 500
    assert result["technologies"] == ["1.25", "Example", "nginx"]
    assert result["cloud_provider_hints"] == ["AWS"]
    assert all(
        hostname == "example.com" or hostname.endswith(".example.com")
        for service in result["services"]
        for hostname in service["hostnames"] + service["domains"]
    )


@pytest.mark.anyio
async def test_shodan_search_is_disabled_without_api_key(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.delenv(shodan_client.SHODAN_API_KEY_ENV, raising=False)

    result = await shodan_client.search_shodan_for_domain("example.com")

    assert result["configured"] is False
    assert result["services"] == []
    assert result["subdomains"] == []


@pytest.mark.anyio
async def test_shodan_search_rejects_out_of_scope_target(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setenv(shodan_client.SHODAN_API_KEY_ENV, "test-key")

    def unexpected_request(*args, **kwargs):
        raise AssertionError("Shodan must not be queried outside configured scope")

    monkeypatch.setattr(shodan_client, "urlopen", unexpected_request)
    with pytest.raises(ValueError, match="outside"):
        await shodan_client.search_shodan_for_domain("outside.test")


@pytest.mark.anyio
async def test_shodan_agent_reports_unconfigured_integration(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.delenv(shodan_client.SHODAN_API_KEY_ENV, raising=False)
    task = Task(title="Shodan passive recon", input={"target": "example.com"})

    result = await execute_shodan_recon(Agent(id="test", name="Test"), task)

    assert result["success"] is True
    assert result["output"]["configured"] is False
    assert result["metadata"]["active_scanning_performed"] is False


def test_shodan_agent_registration_is_repeatable():
    class FakeRegistry:
        def __init__(self):
            self.agent = None

        def get(self, agent_id):
            assert agent_id == AGENT_ID
            return self.agent

        def register(self, agent):
            self.agent = agent

        def update_capabilities(self, agent_id, capabilities):
            self.agent = self.agent.model_copy(update={"capabilities": capabilities})

    class FakeEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeEngine()
    register_shodan_recon(registry, engine)
    register_shodan_recon(registry, engine)

    assert registry.agent.id == AGENT_ID
    assert registry.agent.capabilities == AGENT_CAPABILITIES
    assert engine.executors[AGENT_ID] is execute_shodan_recon



@pytest.mark.anyio
async def test_shodan_agent_rejects_out_of_scope_before_dns(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    def unexpected_dns(*args, **kwargs):
        raise AssertionError("Out-of-scope targets must be rejected before DNS resolution")

    monkeypatch.setattr("app.agents.shodan_recon.socket.getaddrinfo", unexpected_dns)
    task = Task(title="Out-of-scope recon", input={"target": "outside.test"})

    with pytest.raises(ValueError, match="outside"):
        await execute_shodan_recon(Agent(id="test", name="Test"), task)
