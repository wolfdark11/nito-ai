import socket

import pytest

from app.agents import asset_inventory, report_generation
from app.agents.registry import Agent
from app.models.task import Task


@pytest.mark.anyio
async def test_asset_inventory_result_flows_into_report_generation(monkeypatch):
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

    inventory_task = Task(
        title="Passive inventory",
        input={"target": "example.com"},
    )
    inventory_result = await asset_inventory.execute_asset_inventory(
        Agent(
            id=asset_inventory.AGENT_ID,
            name=asset_inventory.AGENT_NAME,
        ),
        inventory_task,
    )

    report_task = Task(
        title="Generate report from inventory",
        input={
            "parameters": {
                "target": "example.com",
                "findings": [],
            },
            "dependency_results": {
                "inventory": {
                    "task_id": inventory_task.id,
                    "agent_id": asset_inventory.AGENT_ID,
                    "result": inventory_result,
                }
            },
        },
    )
    report_result = await report_generation.execute_report_generation(
        Agent(
            id=report_generation.AGENT_ID,
            name=report_generation.AGENT_NAME,
        ),
        report_task,
    )

    report = report_result["output"]["report_markdown"]
    assert report_result["success"] is True
    assert report_result["output"]["finding_count"] == 0
    assert "## Dependency Results" in report
    assert "Inventory for example.com" in report
    assert "192.0.2.44" in report
    assert "# Passive Asset Inventory Report" in report
    assert "No findings were supplied for this report." in report
