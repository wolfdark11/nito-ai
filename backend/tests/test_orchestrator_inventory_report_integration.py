import asyncio

import pytest

from app.agents import asset_inventory
from app.agents.asset_inventory import register_asset_inventory
from app.agents.registry import registry
from app.agents.report_generation import (
    AGENT_ID as REPORT_AGENT_ID,
    register_report_generation,
)
from app.core.execution_engine import ExecutionEngine
from app.core.scope import SCOPE_ENV_VAR
from app.executors.registry import executor_registry
from app.models.plan import ExecutionPlan
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.orchestrator import AgentOrchestrator
from app.services.plan_execution_coordinator import PlanExecutionCoordinator
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore
from app.services.plan_task_materializer import PlanTaskMaterializer
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_real_orchestrator_hands_inventory_result_to_report(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    def fake_getaddrinfo(host, port, family, socktype):
        assert host == "example.com"
        return [
            (2, 1, 6, "", ("192.0.2.44", 0)),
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
    monkeypatch.setattr(asset_inventory, "search_shodan_for_domain", fake_shodan_lookup)
    monkeypatch.setattr(
        asset_inventory,
        "search_certificate_transparency",
        fake_certificate_lookup,
    )

    engine = ExecutionEngine(max_workers=1)
    register_asset_inventory(registry, engine)
    register_report_generation(registry, engine)

    plan = ExecutionPlan.model_validate(
        {
            "goal": "Generate a report from passive asset inventory evidence",
            "authorized_scope": "example.com test fixture only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "inventory",
                    "title": "Collect passive inventory evidence",
                    "action": "asset_inventory",
                    "input": {"target": "example.com"},
                },
                {
                    "id": "report",
                    "title": "Generate report from inventory",
                    "action": "report_generation",
                    "depends_on": ["inventory"],
                    "input": {
                        "target": "example.com",
                        "findings": [],
                    },
                },
            ],
        }
    )

    plan_store = PlanStore()
    session_store = PlanSessionStore()
    scheduler = OrchestrationScheduler()
    materializer = PlanTaskMaterializer()

    try:
        plan_store.create(plan)
        plan_store.approve(
            plan.plan_id,
            approved_by="integration-test-operator",
            approval_note="Approved deterministic passive integration fixture",
        )
        session = session_store.create(plan.plan_id)
        run = scheduler.create_run(session.session_id)
        tasks = materializer.materialize(run.run_id)

        orchestrator = AgentOrchestrator(
            agent_registry=registry,
            executors=executor_registry,
            tasks=task_manager,
            engine=engine,
        )
        coordinator = PlanExecutionCoordinator(
            scheduler=scheduler,
            materializer=materializer,
            tasks=task_manager,
            agent_orchestrator=orchestrator,
        )

        await engine.start()

        inventory_progress = await coordinator.advance(run.run_id)
        assert inventory_progress.action == "dispatched"
        assert inventory_progress.active_step_id == "inventory"
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        report_progress = await coordinator.advance(run.run_id)
        assert report_progress.action == "dispatched"
        assert report_progress.active_step_id == "report"
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        final = await coordinator.advance(run.run_id)
        assert final.action == "completed"
        assert final.run.status == "completed"

        report_task_id = materializer.get_task_id(run.run_id, "report")
        report_task = task_manager.get_task(report_task_id)
        assert report_task.status == "completed"
        report = report_task.result["output"]["report_markdown"]
        assert "## Dependency Results" in report
        assert "Inventory for example.com" in report
        assert "192.0.2.44" in report
        assert "# Passive Asset Inventory Report" in report
        assert report_task.result["metadata"]["source"] == "task_input_and_dependency_results"

        inventory_task_id = materializer.get_task_id(run.run_id, "inventory")
        inventory_task = task_manager.get_task(inventory_task_id)
        assert inventory_task.status == "completed"
        assert inventory_task.result["metadata"]["active_scanning_performed"] is False
        assert [step.status for step in final.run.steps] == ["completed", "completed"]
        assert len(tasks) == 2
    finally:
        await engine.stop()
        executor_registry.unregister(asset_inventory.AGENT_ID)
        executor_registry.unregister(REPORT_AGENT_ID)
        registry.unregister(asset_inventory.AGENT_ID)
        registry.unregister(REPORT_AGENT_ID)
