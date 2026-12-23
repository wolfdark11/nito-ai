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
async def test_configuration_and_web_application_findings_reach_final_report(monkeypatch):
    from app.agents.configuration_audit import register_configuration_audit
    from app.agents.report_generation import register_report_generation
    from app.agents import web_application_audit
    from app.agents.web_application_audit import register_web_application_audit
    from app.core.scope import SCOPE_ENV_VAR

    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setattr(
        web_application_audit,
        "_inspect_https_target",
        lambda target_url, request_path, allowed_domains, *, include_application_headers: {
            "status_code": 200,
            "final_host": "example.com",
            "redirect_count": 0,
            "headers": {
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
            },
            "missing_security_headers": ["x-frame-options"],
            "set_cookie_headers": [
                "session=private-test-value; Secure; HttpOnly; SameSite=Lax"
            ],
            "cookie_headers_truncated": False,
        },
    )

    engine = ExecutionEngine(max_workers=1)
    register_configuration_audit(registry, engine)
    register_report_generation(registry, engine)
    register_web_application_audit(registry, engine)

    plan = ExecutionPlan.model_validate(
        {
            "goal": "Aggregate configuration and web application findings",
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
                    "id": "web-application",
                    "title": "Review web application response",
                    "action": "web_application_audit",
                    "depends_on": ["configuration"],
                    "input": {"target": "example.com"},
                },
                {
                    "id": "report",
                    "title": "Generate combined security report",
                    "action": "report_generation",
                    "depends_on": ["configuration", "web-application"],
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
        assert "Missing security header: x-frame-options" in report_markdown
        assert "private-test-value" not in str(report_task.result)
    finally:
        await engine.stop()
