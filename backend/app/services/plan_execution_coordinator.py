import asyncio

from app.models.execution import ExecutionResult
from app.models.run import PlanExecutionProgress
from app.services.orchestration_scheduler import orchestration_scheduler
from app.services.plan_task_materializer import plan_task_materializer
from app.services.orchestrator import orchestrator
from app.services.task_manager import task_manager


class PlanExecutionCoordinator:
    """Advance an approved plan by dispatching one dependency-ready task at a time."""

    def __init__(
        self,
        scheduler=orchestration_scheduler,
        materializer=plan_task_materializer,
        tasks=task_manager,
        agent_orchestrator=orchestrator,
    ):
        self.scheduler = scheduler
        self.materializer = materializer
        self.tasks = tasks
        self.agent_orchestrator = agent_orchestrator
        self._advance_lock = asyncio.Lock()

    async def _db(self, function, *args):
        return await asyncio.to_thread(function, *args)

    async def _cancel_skipped_tasks(self, run_id: str):
        run = await self._db(self.scheduler.get_run, run_id)
        if run is None:
            return
        for step in run.steps:
            if step.status != "skipped":
                continue
            task_id = await self._db(
                self.materializer.get_task_id,
                run_id,
                step.step_id,
            )
            if task_id is None:
                continue
            task = await self._db(self.tasks.get_task, task_id)
            if task is not None and task.status in {"pending", "queued"}:
                try:
                    await self._db(self.tasks.update_status, task_id, "cancelled")
                except ValueError:
                    pass

    async def _fail_missing_task(self, run_id: str, step_id: str, message: str):
        run = await self._db(self.scheduler.fail_step, run_id, step_id, message)
        await self._cancel_skipped_tasks(run_id)
        run = await self._db(self.scheduler.get_run, run_id)
        return PlanExecutionProgress(
            action="failed",
            run=run,
            active_step_id=step_id,
        )

    async def _dependency_results(self, run_id: str, step) -> dict:
        results = {}
        for dependency_id in step.depends_on:
            dependency_task_id = await self._db(
                self.materializer.get_task_id,
                run_id,
                dependency_id,
            )
            if dependency_task_id is None:
                raise ValueError(
                    f"Dependency '{dependency_id}' has no materialized task"
                )
            dependency_task = await self._db(
                self.tasks.get_task,
                dependency_task_id,
            )
            if dependency_task is None or dependency_task.status != "completed":
                raise ValueError(
                    f"Dependency '{dependency_id}' has not completed successfully"
                )
            if dependency_task.result is None:
                raise ValueError(
                    f"Dependency '{dependency_id}' has no execution result"
                )
            validated_result = ExecutionResult.model_validate(
                dependency_task.result
            )
            results[dependency_id] = {
                "task_id": dependency_task.id,
                "agent_id": dependency_task.agent_id,
                "result": validated_result.model_dump(
                    mode="json",
                    include={"success", "summary", "output"},
                ),
            }
        return results

    async def _dispatch(self, run_id: str, step_id: str, task_id: str):
        try:
            run = await self._db(self.scheduler.get_run, run_id)
            step = next(
                (item for item in run.steps if item.step_id == step_id),
                None,
            ) if run is not None else None
            if step is None:
                raise LookupError("Orchestration step not found")
            if step.depends_on:
                dependency_results = await self._dependency_results(run_id, step)
                updated = await self._db(
                    self.tasks.update_pending_input,
                    task_id,
                    {"dependency_results": dependency_results},
                )
                if updated is None:
                    raise LookupError("Dependent task was not found")
            task = await self.agent_orchestrator.dispatch_existing_task(task_id)
        except Exception as exc:
            current = await self._db(self.tasks.get_task, task_id)
            if current is not None and current.status in {"pending", "queued"}:
                try:
                    await self._db(self.tasks.update_status, task_id, "cancelled")
                except ValueError:
                    pass
            run = await self._db(self.scheduler.fail_step, run_id, step_id, str(exc))
            await self._cancel_skipped_tasks(run_id)
            run = await self._db(self.scheduler.get_run, run_id)
            return PlanExecutionProgress(
                action="failed",
                run=run,
                active_step_id=step_id,
                task_id=task_id,
            )

        run = await self._db(self.scheduler.get_run, run_id)
        if run is None:
            raise LookupError("Orchestration run not found")
        return PlanExecutionProgress(
            action="dispatched",
            run=run,
            active_step_id=step_id,
            task_id=task.id,
        )

    async def advance(self, run_id: str) -> PlanExecutionProgress:
        async with self._advance_lock:
            return await self._advance(run_id)

    async def _advance(self, run_id: str) -> PlanExecutionProgress:
        run = await self._db(self.scheduler.get_run, run_id)
        if run is None:
            raise LookupError("Orchestration run not found")

        if run.status == "completed":
            return PlanExecutionProgress(action="completed", run=run)
        if run.status == "failed":
            return PlanExecutionProgress(action="failed", run=run)

        active_step = next(
            (step for step in run.steps if step.status == "running"),
            None,
        )

        if active_step is not None:
            task_id = await self._db(
                self.materializer.get_task_id,
                run_id,
                active_step.step_id,
            )
            if task_id is None:
                return await self._fail_missing_task(
                    run_id,
                    active_step.step_id,
                    "No task is linked to the active orchestration step",
                )

            task = await self._db(self.tasks.get_task, task_id)
            if task is None:
                return await self._fail_missing_task(
                    run_id,
                    active_step.step_id,
                    "The task linked to the active step no longer exists",
                )

            if task.status == "completed":
                run = await self._db(
                    self.scheduler.complete_step,
                    run_id,
                    active_step.step_id,
                )
                if run.status == "completed":
                    return PlanExecutionProgress(action="completed", run=run)
            elif task.status in {"failed", "cancelled"}:
                run = await self._db(
                    self.scheduler.fail_step,
                    run_id,
                    active_step.step_id,
                    task.error or f"Task ended with status: {task.status}",
                )
                await self._cancel_skipped_tasks(run_id)
                run = await self._db(self.scheduler.get_run, run_id)
                return PlanExecutionProgress(
                    action="failed",
                    run=run,
                    active_step_id=active_step.step_id,
                    task_id=task_id,
                )
            elif task.status == "pending":
                return await self._dispatch(
                    run_id,
                    active_step.step_id,
                    task_id,
                )
            else:
                return PlanExecutionProgress(
                    action="waiting",
                    run=run,
                    active_step_id=active_step.step_id,
                    task_id=task_id,
                )

        if run.ready_step_ids:
            next_task_id = await self._db(
                self.materializer.get_task_id,
                run_id,
                run.ready_step_ids[0],
            )
            if next_task_id is None:
                raise ValueError(
                    "Materialize the approved plan tasks before advancing the run"
                )

        step = await self._db(self.scheduler.claim_next_ready_step, run_id)
        if step is None:
            refreshed = await self._db(self.scheduler.get_run, run_id)
            if refreshed is None:
                raise LookupError("Orchestration run not found")
            action = "completed" if refreshed.status == "completed" else "waiting"
            return PlanExecutionProgress(action=action, run=refreshed)

        task_id = await self._db(
            self.materializer.get_task_id,
            run_id,
            step.step_id,
        )
        if task_id is None:
            return await self._fail_missing_task(
                run_id,
                step.step_id,
                "No materialized task exists for the ready orchestration step",
            )

        return await self._dispatch(run_id, step.step_id, task_id)


plan_execution_coordinator = PlanExecutionCoordinator()
