import asyncio
import socket

from app.agents.registry import Agent
from app.core.scope import (
    SCOPE_ENV_VAR,
    configured_scope_domains,
    normalize_domain,
)
from app.models.task import Task
from app.services.certificate_transparency import search_certificate_transparency
from app.services.shodan_client import search_shodan_for_domain


AGENT_ID = "nito-asset-inventory-001"
AGENT_NAME = "NITO Asset Inventory"
AGENT_CAPABILITIES = [
    "asset_inventory",
    "passive_dns",
    "passive_subdomain_discovery",
    "passive_service_inventory",
    "technology_fingerprinting",
    "cloud_asset_hints",
]


async def execute_asset_inventory(agent: Agent, task: Task) -> dict:
    """Build a scoped inventory from DNS and optional read-only index enrichment."""
    task_parameters = task.input.get("parameters", task.input)
    if not isinstance(task_parameters, dict):
        raise ValueError("Task parameters must be an object")
    if "authorized_domains" in task.input or "authorized_domains" in task_parameters:
        raise ValueError(
            "Task-supplied authorized_domains are not accepted; configure scope on the server"
        )

    target = normalize_domain(task_parameters.get("target"))
    configured_scope = configured_scope_domains()
    if target not in configured_scope:
        raise ValueError("Target is outside the server-configured asset inventory scope")

    records = await asyncio.to_thread(
        socket.getaddrinfo, target, None, socket.AF_UNSPEC, socket.SOCK_STREAM
    )
    addresses = sorted({record[4][0] for record in records})

    enrichment_result = None
    enrichment_error = None
    try:
        enrichment_result = await search_shodan_for_domain(target, addresses)
    except RuntimeError as exc:
        enrichment_error = str(exc)

    ct_result = None
    ct_error = None
    try:
        ct_result = await search_certificate_transparency(target)
    except RuntimeError as exc:
        ct_error = str(exc)

    shodan_subdomains = (
        enrichment_result.get("subdomains", []) if enrichment_result else []
    )
    ct_subdomains = ct_result.get("subdomains", []) if ct_result else []
    subdomains = sorted(set(shodan_subdomains) | set(ct_subdomains))
    enrichment_configured = bool(
        enrichment_result and enrichment_result.get("configured")
    )
    output = {
        "inventory_type": "combined_passive_asset_inventory",
        "target": target,
        "addresses": addresses,
        "address_count": len(addresses),
        "subdomains": subdomains,
        "subdomain_sources": {
            "shodan_or_internetdb": sorted(set(shodan_subdomains)),
            "certificate_transparency": sorted(set(ct_subdomains)),
        },
        "services": enrichment_result.get("services", []) if enrichment_result else [],
        "service_count": len(enrichment_result.get("services", [])) if enrichment_result else 0,
        "technologies": enrichment_result.get("technologies", []) if enrichment_result else [],
        "cloud_provider_hints": (
            enrichment_result.get("cloud_provider_hints", []) if enrichment_result else []
        ),
        "shodan": enrichment_result or {
            "configured": None,
            "lookup_failed": True,
            "error": enrichment_error,
            "message": "Third-party index enrichment could not be completed",
        },
        "certificate_transparency": ct_result or {
            "enabled": None,
            "lookup_failed": True,
            "error": ct_error,
            "message": "Certificate transparency lookup could not be completed",
        },
        "evidence_notes": [
            "Subdomains are observations from passive third-party datasets, not proof of current control.",
            "Indexed IP, port, service, technology, and cloud hints may be stale or shared with other tenants.",
            "Certificate transparency entries show certificate issuance data, not verified live hosts.",
        ],
        "collection_limits": {
            "dns": "System resolver A/AAAA lookup",
            "index_enrichment": "Read-only third-party index lookup; no active probing",
            "certificate_transparency": "Read-only crt.sh certificate log query; opt-in",
            "shodan_results_max": 100,
            "internetdb_max_ips": 20,
            "certificate_transparency_max_records": 5000,
        },
    }
    return {
        "success": True,
        "summary": (
            f"Inventory for {target}: {len(addresses)} DNS address(es), "
            f"{len(subdomains)} passive subdomain observation(s), "
            f"{output['service_count']} indexed service record(s)"
        ),
        "output": output,
        "metadata": {
            "agent_id": AGENT_ID,
            "scope_enforced": True,
            "scope_source": "server_configuration",
            "shodan_enrichment_configured": enrichment_configured,
            "certificate_transparency_enabled": bool(
                ct_result and ct_result.get("enabled")
            ),
            "active_scanning_performed": False,
        },
    }


def register_asset_inventory(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Combined passive DNS, certificate-transparency and optional "
                    "read-only third-party index inventory for exact server-allowlisted "
                    "domains. No active scanning."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_asset_inventory)
