"""Dedicated read-only Shodan/InternetDB reconnaissance agent."""
import asyncio
import socket

from app.agents.registry import Agent
from app.core.scope import configured_scope_domains, normalize_domain
from app.models.task import Task
from app.services.shodan_client import is_enrichment_configured, search_shodan_for_domain


AGENT_ID = "nito-shodan-recon-001"
AGENT_NAME = "NITO Shodan Recon"
AGENT_CAPABILITIES = [
    "shodan_recon",
    "passive_subdomain_discovery",
    "passive_service_inventory",
    "technology_fingerprinting",
    "cloud_asset_hints",
]


async def execute_shodan_recon(agent: Agent, task: Task) -> dict:
    parameters = task.input.get("parameters", task.input)
    if not isinstance(parameters, dict):
        raise ValueError("Task parameters must be an object")
    if "authorized_domains" in task.input or "authorized_domains" in parameters:
        raise ValueError("Task-supplied authorized_domains are not accepted")

    target = normalize_domain(parameters.get("target"))
    if target not in configured_scope_domains():
        raise ValueError("Target is outside the server-configured security scope")
    addresses = []
    if is_enrichment_configured():
        records = await asyncio.to_thread(
            socket.getaddrinfo, target, None, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
        addresses = sorted({record[4][0] for record in records})
    result = await search_shodan_for_domain(target, addresses)
    source = result.get("source", "shodan")
    return {
        "success": True,
        "summary": (
            f"{source} returned {result.get('returned_matches', result.get('successful_ip_count', 0))} "
            f"indexed record(s) for {target}"
            if result.get("configured")
            else f"Index enrichment is not configured for {target}"
        ),
        "output": {
            "inventory_type": "read_only_indexed_recon",
            "target": target,
            "resolved_addresses": addresses,
            **result,
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "scope_enforced": True,
            "scope_source": "server_configuration",
            "collection_mode": "read_only_third_party_index",
            "active_scanning_performed": False,
        },
    }


def register_shodan_recon(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Read-only Shodan or optional InternetDB index lookup for "
                    "explicitly allowlisted domains. Returns indexed hostnames, "
                    "service/port observations, technology indicators and "
                    "cloud-provider hints; performs no active scans."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)
    execution_engine.register_executor(AGENT_ID, execute_shodan_recon)
