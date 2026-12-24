import socket

import pytest

from app.agents import asset_inventory
from app.agents.registry import Agent
from app.models.task import Task


@pytest.mark.anyio
async def test_asset_inventory_embeds_report_in_execution_result(monkeypatch):
    monkeypatch.setenv(asset_inventory.SCOPE_ENV_VAR, "example.com")

    def fake_getaddrinfo(host, port, family, socktype):
        assert host == "example.com"
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.0.2.44", 0),
            )
        ]

    async def fake_shodan_lookup(*args, **kwargs):
        return {
            "configured": False,
            "source": "disabled",
            "subdomains": [],
            "services": [],
            "technologies": [],
            "cloud_provider_hints": [],
        }

    async def fake_certificate_lookup(*args, **kwargs):
        return {
            "enabled": False,
            "source": "crt.sh",
            "records_matching_scope": 0,
            "subdomains": [],
        }

    monkeypatch.setattr(asset_inventory.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(
        asset_inventory, "search_shodan_for_domain", fake_shodan_lookup
    )
    monkeypatch.setattr(
        asset_inventory, "search_certificate_transparency", fake_certificate_lookup
    )

    task = Task(title="Inventory report integration", input={"target": "example.com"})
    result = await asset_inventory.execute_asset_inventory(
        Agent(id="test-agent", name="Test Agent"), task
    )

    output = result["output"]
    report = output["report_markdown"]

    assert result["success"] is True
    assert output["target"] == "example.com"
    assert output["addresses"] == ["192.0.2.44"]
    assert output["collected_at"]
    assert "# Passive Asset Inventory Report" in report
    assert "**Target:** example.com" in report
    assert "DNS address observations: 1" in report
    assert "192.0.2.44" in report
    assert "No passive subdomain observations returned." in report
    assert result["metadata"]["active_scanning_performed"] is False
