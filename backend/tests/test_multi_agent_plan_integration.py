import asyncio
from uuid import uuid4

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.executors.registry import executor_registry
from app.models.plan import ExecutionPlan
from app.services.execution_history import execution_history
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.orchestrator import AgentOrchestrator
from app.services.plan_execution_coordinator import PlanExecutionCoordinator
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore
from app.services.plan_task_materializer import PlanTaskMaterializer
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_approved_two_agent_plan_executes_in_dependency_order():
    suffix = uuid4().hex
    inventory_agent_id = f"nito-integration-inventory-{suffix}"
    headers_agent_id = f"nito-integration-headers-{suffix}"
    executed_actions = []
    engine = ExecutionEngine(max_workers=1)

    async def inventory_executor(agent, task):
        executed_actions.append(task.input["action"])
        return {
            "success": True,
            "summary": "Scoped asset inventory completed",
            "output": {"target": task.input["parameters"]["target"]},
        }

    async def headers_executor(agent, task):
        executed_actions.append(task.input["action"])
        return {
            "success": True,
            "summary": "HTTPS security-header review completed",
            "output": {"target": task.input["parameters"]["target"]},
        }

    registry.register(
        Agent(
            id=inventory_agent_id,
            name="Integration Asset Inventory",
            capabilities=["asset_inventory"],
        )
    )
    registry.register(
        Agent(
            id=headers_agent_id,
            name="Integration Web Security Headers",
            capabilities=["web_security_headers"],
        )
    )
    engine.register_executor(inventory_agent_id, inventory_executor)
    engine.register_executor(headers_agent_id, headers_executor)

    plan = ExecutionPlan.model_validate(
        {
            "goal": "Verify end-to-end multi-agent orchestration",
            "authorized_scope": "example.com test fixture only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "inventory",
                    "title": "Inventory the approved asset",
                    "action": "asset_inventory",
                    "agent_id": inventory_agent_id,
                    "input": {"target": "example.com"},
                },
                {
                    "id": "headers",
                    "title": "Review HTTPS response headers",
                    "action": "web_security_headers",
                    "agent_id": headers_agent_id,
                    "depends_on": ["inventory"],
                    "input": {"target": "example.com"},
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
            approval_note="Authorized integration test execution",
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

        first = await coordinator.advance(run.run_id)
        assert first.action == "dispatched"
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        second = await coordinator.advance(run.run_id)
        assert second.action == "dispatched"
        assert second.active_step_id == "headers"
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        final = await coordinator.advance(run.run_id)

        assert final.action == "completed"
        assert final.run.status == "completed"
        assert [step.status for step in final.run.steps] == [
            "completed",
            "completed",
        ]
        assert executed_actions == ["asset_inventory", "web_security_headers"]
        assert all(task_manager.get_task(task.id).status == "completed" for task in tasks)
        assert all(
            execution_history.get_by_task(task.id)[0]["status"] == "completed"
            for task in tasks
        )
    finally:
        await engine.stop()
        executor_registry.unregister(inventory_agent_id)
        executor_registry.unregister(headers_agent_id)



@pytest.mark.anyio
async def test_configuration_and_headers_findings_reach_final_report():
    from app.agents.configuration_audit import register_configuration_audit
    from app.agents.registry import Agent
    from app.agents.report_generation import register_report_generation

    suffix = uuid4().hex
    headers_agent_id = f"nito-integration-headers-{suffix}"
    engine = ExecutionEngine(max_workers=1)

    async def headers_executor(agent, task):
        return {
            "success": True,
            "summary": "HTTPS security-header review completed",
            "output": {
                "target": task.input["parameters"]["target"],
                "missing_security_headers": ["content-security-policy"],
            },
        }

    register_configuration_audit(registry, engine)
    register_report_generation(registry, engine)
    registry.register(
        Agent(
            id=headers_agent_id,
            name="Integration Web Security Headers",
            capabilities=["web_security_headers"],
        )
    )
    engine.register_executor(headers_agent_id, headers_executor)

    plan = ExecutionPlan.model_validate(
        {
            "goal": "Aggregate configuration and HTTPS header findings",
            "authorized_scope": "example.com test fixture only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "configuration",
                    "title": "Review supplied configuration snapshot",
                    "action": "configuration_audit",
                    "input": {
                        "target": "example.com",
                        "settings": {"debug_mode": True},
                    },
                },
                {
                    "id": "headers",
                    "title": "Review HTTPS security headers",
                    "action": "web_security_headers",
                    "agent_id": headers_agent_id,
                    "depends_on": ["configuration"],
                    "input": {"target": "example.com"},
                },
                {
                    "id": "report",
                    "title": "Generate combined security report",
                    "action": "report_generation",
                    "depends_on": ["configuration", "headers"],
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
            approval_note="Authorized read-only integration fixture",
        )
        session = session_store.create(plan.plan_id)
        run = scheduler.create_run(session.session_id)
        materializer.materialize(run.run_id)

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
        for _ in range(3):
            progress = await coordinator.advance(run.run_id)
            assert progress.action == "dispatched"
            await asyncio.wait_for(engine.queue.join(), timeout=5)

        final = await coordinator.advance(run.run_id)
        assert final.action == "completed"
        assert final.run.status == "completed"

        report_task_id = materializer.get_task_id(run.run_id, "report")
        report_task = task_manager.get_task(report_task_id)
        assert report_task.status == "completed"
        assert report_task.result["output"]["finding_count"] == 2
        report_markdown = report_task.result["output"]["report_markdown"]
        assert "Debug mode is enabled" in report_markdown
        assert "Missing security header: content-security-policy" in report_markdown
    finally:
        await engine.stop()
        executor_registry.unregister(headers_agent_id)
