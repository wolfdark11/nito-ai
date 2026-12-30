import asyncio
import os
import socket
from datetime import datetime, timezone

from app.agents.registry import Agent
from app.core.scope import (
    SCOPE_ENV_VAR,
    configured_scope_domains,
    normalize_domain,
)
from app.models.task import Task
from app.services.certificate_transparency import search_certificate_transparency
from app.services.passive_dns import collect_dns_records
from app.services.shodan_client import search_shodan_for_domain


PASSIVE_DNS_ENV_VAR = "NITO_PASSIVE_DNS_CNAME_ENABLED"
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


def _report_cell(value) -> str:
    """Escape untrusted values before placing them in a Markdown report."""
    text = str(value if value is not None else "unknown")
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace(chr(96), chr(92) + chr(96))
        .replace("*", "\\*")
        .replace("_", "\\_")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\n", " ")
        .replace("\r", " ")
    )

def build_inventory_report(output: dict, collected_at: str) -> str:
    """Render a concise, provenance-aware report from passive inventory data."""
    target = _report_cell(output.get("target"))
    addresses = output.get("addresses") or []
    subdomains = output.get("subdomains") or []
    services = output.get("services") or []
    technologies = output.get("technologies") or []
    cloud_hints = output.get("cloud_provider_hints") or []
    sources = output.get("subdomain_sources") or {}
    shodan = output.get("shodan") or {}
    ct = output.get("certificate_transparency") or {}

    lines = [
        "# Passive Asset Inventory Report",
        "",
        f"**Target:** {target}",
        f"**Collection time:** {_report_cell(collected_at)}",
        "**Collection mode:** Passive DNS and read-only third-party datasets",
        "",
        "## Executive Summary",
        "",
        f"- DNS address observations: {len(addresses)}",
        f"- Passive subdomain observations: {len(subdomains)}",
        f"- Indexed service observations: {len(services)}",
        f"- Technology indicators: {len(technologies)}",
        f"- Cloud-provider hints: {len(cloud_hints)}",
        "",
        "## DNS Address Observations",
        "",
    ]
    if addresses:
        lines.extend(f"- {_report_cell(address)}" for address in addresses)
    else:
        lines.append("No address observations returned; this is not evidence that assets do not exist.")
    lines.extend(["", "## Passive Subdomain Observations", ""])
    if subdomains:
        lines.extend(["| Hostname | Source | Evidence classification |", "|---|---|---|"])
        shodan_names = set(sources.get("shodan_or_internetdb") or [])
        ct_names = set(sources.get("certificate_transparency") or [])
        for hostname in sorted(set(subdomains)):
            observed_sources = []
            if hostname in shodan_names:
                observed_sources.append("Shodan / InternetDB")
            if hostname in ct_names:
                observed_sources.append("Certificate Transparency")
            lines.append(
                f"| {_report_cell(hostname)} | {_report_cell(', '.join(observed_sources) or 'Unknown')} | "
                "Historical/indexed observation; current availability and ownership unverified |"
            )
    else:
        lines.append("No passive subdomain observations returned.")
    lines.extend(["", "## Indexed Service Observations", ""])
    if services:
        lines.extend([
            "| IP | Port | Transport | Product | Version | Indexed observation time |",
            "|---|---:|---|---|---|---|",
        ])
        for service in services:
            lines.append(
                "| " + " | ".join(_report_cell(service.get(key)) for key in (
                    "ip", "port", "transport", "product", "version", "observed_at"
                )) + " |"
            )
        lines.append("")
        lines.append("These are third-party index observations, not live-confirmed services.")
    else:
        lines.append("No indexed service observations returned.")
    lines.extend(["", "## Technology Indicators", ""])
    lines.extend([f"- {_report_cell(item)}" for item in technologies] or ["No technology indicators returned."])
    lines.extend(["", "## Cloud Provider Hints", ""])
    lines.extend([f"- {_report_cell(item)} (heuristic; not verified account ownership)" for item in cloud_hints] or ["No cloud-provider hints returned."])
    lines.extend([
        "",
        "## Source and Collection Status",
        "",
        f"- DNS: system resolver A/AAAA result at collection time ({_report_cell(collected_at)}).",
        f"- Shodan / InternetDB: {_report_cell(shodan.get('source', 'not configured'))}; "
        f"configured={_report_cell(shodan.get('configured', 'unknown'))}; "
        "third-party indexed data may be stale or reflect shared hosting.",
        f"- Certificate Transparency: enabled={_report_cell(ct.get('enabled', False))}; "
        f"matching certificate records={_report_cell(ct.get('records_matching_scope', 0))}; "
        "historical certificate-log evidence, not proof of a live host.",
        "",
        "## Evidence Limitations",
        "",
        "- DNS answers are resolver observations and do not prove legal ownership.",
        "- Certificate Transparency entries are historical certificate-log evidence and do not prove current host availability.",
        "- Indexed IP, port, service, and technology observations are not live-confirmed.",
        "- Cloud-provider hints are heuristic matches, not verified cloud-account attribution.",
        "- Missing observations do not prove that assets do not exist.",
        "- No active scanning, port probing, HTTP requests, brute forcing, or exploitation was performed.",
        "",
    ])
    return "\n".join(lines)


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
    passive_dns_enabled = os.environ.get(PASSIVE_DNS_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    dns_records: list[dict] = []
    if passive_dns_enabled:
        dns_hosts = [target] + [
            host
            for host in subdomains
            if host == target or host.endswith("." + target)
        ]
        dns_records = await asyncio.to_thread(collect_dns_records, dns_hosts)
    enrichment_configured = bool(
        enrichment_result and enrichment_result.get("configured")
    )
    collected_at = datetime.now(timezone.utc).isoformat()
    output = {
        "inventory_type": "combined_passive_asset_inventory",
        "target": target,
        "collected_at": collected_at,
        "addresses": addresses,
        "address_count": len(addresses),
        "dns_records": dns_records,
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
            "dns_cname": (
                "Passive CNAME chain snapshot enabled"
                if passive_dns_enabled
                else f"Passive CNAME chain disabled; set {PASSIVE_DNS_ENV_VAR}=true"
            ),
            "index_enrichment": "Read-only third-party index lookup; no active probing",
            "certificate_transparency": "Read-only crt.sh certificate log query; opt-in",
            "shodan_results_max": 100,
            "internetdb_max_ips": 20,
            "certificate_transparency_max_records": 5000,
        },
    }
    output["report_markdown"] = build_inventory_report(output, collected_at)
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
