import asyncio
import ipaddress
import re
import socket

from app.agents.registry import Agent
from app.models.task import Task


AGENT_ID = "nito-asset-inventory-001"
AGENT_NAME = "NITO Asset Inventory"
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


async def execute_asset_inventory(agent: Agent, task: Task) -> dict:
    """Perform passive DNS resolution for one explicitly authorized domain."""
    target_value = task.input.get("target")
    authorized_values = task.input.get("authorized_domains")
    if (
        not isinstance(authorized_values, list)
        or not authorized_values
        or len(authorized_values) > MAX_AUTHORIZED_DOMAINS
    ):
        raise ValueError(
            f"authorized_domains must contain between 1 and {MAX_AUTHORIZED_DOMAINS} exact domains"
        )

    authorized = {_normalize_domain(value) for value in authorized_values}
    target = _normalize_domain(target_value)
    if target not in authorized:
        raise ValueError("Target is outside the explicitly authorized domain scope")

    records = await asyncio.to_thread(
        socket.getaddrinfo, target, None, socket.AF_UNSPEC, socket.SOCK_STREAM
    )
    addresses = sorted({record[4][0] for record in records})
    return {
        "agent_id": AGENT_ID,
        "inventory_type": "passive_dns",
        "target": target,
        "scope_match": True,
        "authorization_verified": False,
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
                    "Passive DNS asset inventory for one exact, explicitly "
                    "authorized domain. Performs no port scanning or exploitation."
                ),
            )
        )
    execution_engine.register_executor(AGENT_ID, execute_asset_inventory)
