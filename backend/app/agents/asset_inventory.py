import asyncio
import ipaddress
import os
import re
import socket

from app.agents.registry import Agent
from app.models.task import Task


AGENT_ID = "nito-asset-inventory-001"
AGENT_NAME = "NITO Asset Inventory"
SCOPE_ENV_VAR = "NITO_ASSET_INVENTORY_ALLOWED_DOMAINS"
MAX_AUTHORIZED_DOMAINS = 100


def _normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Domain values must be strings")

    if len(value) > 254:
        raise ValueError("Domain name exceeds the maximum supported length")

    value = value.strip()
    if value.endswith("."):
        value = value[:-1]
    if not value or value.endswith("."):
        raise ValueError("A valid exact domain name is required")

    try:
        domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("A valid IDNA domain name is required") from exc

    if len(domain) > 253 or "*" in domain:
        raise ValueError("A valid exact domain name is required")

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not accepted as domain names")

    labels = domain.split(".")
    if len(labels) < 2 or any(
        not label
        or len(label) > 63
        or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
        for label in labels
    ):
        raise ValueError("A valid fully-qualified domain name is required")

    return domain


def _configured_scope_domains() -> set[str]:
    raw_scope = os.environ.get(SCOPE_ENV_VAR, "")
    if not raw_scope.strip():
        raise ValueError(
            f"Server-side asset inventory scope is not configured ({SCOPE_ENV_VAR})"
        )

    values = [value.strip() for value in raw_scope.split(",")]
    if any(not value for value in values):
        raise ValueError("Server-side asset inventory scope contains an empty domain")
    if len(values) > MAX_AUTHORIZED_DOMAINS:
        raise ValueError(
            f"Server-side asset inventory scope cannot exceed {MAX_AUTHORIZED_DOMAINS} domains"
        )

    return {_normalize_domain(value) for value in values}


async def execute_asset_inventory(agent: Agent, task: Task) -> dict:
    """Perform passive DNS resolution within the server-configured domain scope."""
    if "authorized_domains" in task.input:
        raise ValueError(
            "Task-supplied authorized_domains are not accepted; configure scope on the server"
        )

    target = _normalize_domain(task.input.get("target"))
    configured_scope = _configured_scope_domains()
    if target not in configured_scope:
        raise ValueError("Target is outside the server-configured asset inventory scope")

    records = await asyncio.to_thread(
        socket.getaddrinfo, target, None, socket.AF_UNSPEC, socket.SOCK_STREAM
    )
    addresses = sorted({record[4][0] for record in records})
    return {
        "agent_id": AGENT_ID,
        "inventory_type": "passive_dns",
        "target": target,
        "scope_enforced": True,
        "scope_source": "server_configuration",
        "addresses": addresses,
        "address_count": len(addresses),
    }


def register_asset_inventory(registry, execution_engine) -> None:
    if registry.get(AGENT_ID) is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Passive DNS asset inventory restricted to an exact "
                    "server-configured domain allowlist. No port scanning or exploitation."
                ),
            )
        )
    execution_engine.register_executor(AGENT_ID, execute_asset_inventory)
