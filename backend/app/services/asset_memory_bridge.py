"""Bridge completed asset-inventory tasks into Investigation Memory as DNS observations."""

from typing import Any

from app.agents.asset_inventory import AGENT_ID as ASSET_INVENTORY_AGENT_ID
from app.core.scope import configured_scope_domains, normalize_domain
from app.models.investigation import Observation, ObservationCreate
from app.models.passive_analysis import AssetInventoryBridgeResult
from app.services.investigation_memory import (
    InvestigationMemory,
    ScopeViolationError,
    investigation_memory,
)
from app.services.task_manager import task_manager

MAX_DNS_RECORDS = 50
MAX_CNAME_CHAIN = 10


class AssetMemoryBridge:
    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def import_completed_task(
        self,
        session_id: str,
        task_id: str,
        *,
        recorded_by: str,
    ) -> AssetInventoryBridgeResult:
        task = task_manager.get_task(task_id)
        if task is None:
            raise LookupError("Task not found")
        if task.agent_id != ASSET_INVENTORY_AGENT_ID:
            raise ValueError("Task is not an asset inventory task")
        if task.status != "completed":
            raise ValueError("Asset inventory task is not completed")
        result = task.result if isinstance(task.result, dict) else None
        output = result.get("output") if result else None
        if not isinstance(output, dict):
            raise ValueError("Asset inventory task has no structured output")
        try:
            target = normalize_domain(str(output.get("target") or ""))
        except ValueError as exc:
            raise ValueError("Asset inventory task has an invalid target") from exc
        try:
            allowed = configured_scope_domains()
        except ValueError as exc:
            raise ScopeViolationError(
                "Authorized security scope is not configured; DNS observations were not imported"
            ) from exc
        if target not in allowed:
            raise ScopeViolationError(
                "Asset inventory target is outside the authorized security scope"
            )
        records = output.get("dns_records")
        if not isinstance(records, list) or not records:
            raise ValueError(
                "Asset inventory task has no passive DNS CNAME records; "
                "enable passive DNS CNAME collection before running it"
            )

        collected_at = str(output.get("collected_at") or "")[:64]
        created_ids: list[str] = []
        skipped = 0
        seen: set[str] = set()
        for record in records[:MAX_DNS_RECORDS]:
            if not isinstance(record, dict):
                skipped += 1
                continue
            try:
                host = normalize_domain(str(record.get("host") or ""))
            except ValueError:
                skipped += 1
                continue
            if host in seen:
                continue
            seen.add(host)
            if host not in allowed:
                skipped += 1
                continue
            chain = [
                str(item).strip().rstrip(".").lower()[:253]
                for item in (record.get("cname_chain") or [])[:MAX_CNAME_CHAIN]
                if isinstance(item, str) and item.strip()
            ]
            resolution_raw = (
                record.get("resolution")
                if isinstance(record.get("resolution"), dict)
                else {}
            )
            addresses = [
                str(item)[:64]
                for item in (resolution_raw.get("addresses") or [])[:20]
                if isinstance(item, str)
            ]
            status = str(resolution_raw.get("status") or "unknown")[:32]
            data: dict[str, Any] = {
                "host": host,
                "target": target,
                "source_task_id": task_id,
                "source": "asset_inventory",
                "collected_at": collected_at,
                "cname_chain": chain,
                "resolution": {"status": status, "addresses": addresses},
            }
            summary = (
                f"Passive DNS asset for {host}: {len(chain)} CNAME hop(s), "
                f"status {status}"
            )
            observation: Observation = self._memory.add_observation(
                session_id,
                ObservationCreate(
                    kind="dns_asset",
                    target=host,
                    summary=summary[:500],
                    data=data,
                ),
                recorded_by=recorded_by,
            )
            created_ids.append(observation.observation_id)
        if not created_ids:
            raise ValueError("No in-scope DNS records were imported")
        return AssetInventoryBridgeResult(
            session_id=session_id,
            task_id=task_id,
            created_observation_ids=created_ids,
            host_count=len(created_ids),
            skipped_hosts=skipped,
        )


asset_memory_bridge = AssetMemoryBridge()
