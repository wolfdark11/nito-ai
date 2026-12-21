import asyncio
import socket

from app.agents.registry import Agent
from app.core.scope import (
    SCOPE_ENV_VAR,
    configured_scope_domains,
    normalize_domain,
)
from app.models.task import Task


AGENT_ID = "nito-asset-inventory-001"
AGENT_NAME = "NITO Asset Inventory"
AGENT_CAPABILITIES = ["asset_inventory", "passive_dns"]


async def execute_asset_inventory(agent: Agent, task: Task) -> dict:
    """Perform passive DNS resolution within the server-configured domain scope."""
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
    return {
        "success": True,
        "summary": f"Resolved {len(addresses)} address(es) for {target}",
        "output": {
            "inventory_type": "passive_dns",
            "target": target,
            "addresses": addresses,
            "address_count": len(addresses),
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "scope_enforced": True,
            "scope_source": "server_configuration",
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
                    "Passive DNS asset inventory restricted to an exact "
                    "server-configured domain allowlist. No port scanning or exploitation."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_asset_inventory)
