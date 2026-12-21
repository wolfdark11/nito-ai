import asyncio
import logging
import math
from collections.abc import Awaitable, Callable

from app.agents.registry import (
    MAX_CAPABILITIES,
    MAX_CAPABILITY_LENGTH,
    Agent,
    registry,
)
from app.models.task import Task
from app.services.task_manager import task_manager
from app.executors.registry import executor_registry
from app.services.execution_history import execution_history
from app.models.execution import ExecutionResult


logger = logging.getLogger(__name__)
AgentExecutor = Callable[[Agent, Task], Awaitable[dict | ExecutionResult]]


class ExecutionEngine:

    def __init__(self, max_workers: int = 2, executor_timeout_seconds: float = 60):
        if max_workers < 1:
            raise ValueError("max_workers must be at least 1")
        if (
            isinstance(executor_timeout_seconds, bool)
            or not isinstance(executor_timeout_seconds, (int, float))
            or not math.isfinite(executor_timeout_seconds)
            or executor_timeout_seconds <= 0
        ):
            raise ValueError("executor_timeout_seconds must be a finite positive number")
        self.max_workers = max_workers
        self.executor_timeout_seconds = float(executor_timeout_seconds)
        self.queue = asyncio.Queue()
        self.workers = []
        self.agent_locks: dict[str, asyncio.Lock] = {}
        self.queued_task_ids: set[str] = set()
        self.is_running = False
        self._lifecycle_lock = asyncio.Lock()

    def register_executor(self, agent_id: str, executor: AgentExecutor) -> None:
        executor_registry.register(agent_id, executor)

    async def _db(self, function, *args, **kwargs):
        return await asyncio.to_thread(lambda: function(*args, **kwargs))

    async def start(self):
        async with self._lifecycle_lock:
            if self.is_running:
                return
            running_tasks = await self._db(task_manager.list_tasks, "running")
            for task in running_tasks:
                await self._db(
                    execution_history.recover_interrupted_task,
                    task.id,
                    "Execution interrupted by backend restart"
                )
            for agent in await self._db(registry.list_all):
                if agent.status == "running":
                    await self._db(registry.update_status, agent.id, "idle")
            self.workers = [
                asyncio.create_task(self._worker(index))
                for index in range(self.max_workers)
            ]
            self.is_running = True
            try:
                for task in await self._db(task_manager.list_tasks, "queued"):
                    await self._enqueue_task(task.id)
            except BaseException:
                self.is_running = False
                await self.queue.join()
                for _ in self.workers:
                    await self.queue.put(None)
                await asyncio.gather(*self.workers, return_exceptions=True)
                self.workers.clear()
                raise

    async def stop(self):
        async with self._lifecycle_lock:
            if not self.is_running:
                return
            self.is_running = False
            await self.queue.join()
            for _ in self.workers:
                await self.queue.put(None)
            await asyncio.gather(*self.workers, return_exceptions=True)
            self.workers.clear()

    async def _enqueue_task(self, task_id: str):
        if task_id in self.queued_task_ids:
            return
        task = await self._db(task_manager.get_task, task_id)
        if task is None:
            raise ValueError("Task not found")
        if task.status != "queued":
            raise ValueError("Only queued tasks can be executed")
        self.queued_task_ids.add(task_id)
        await self.queue.put(task_id)

    async def enqueue_task(self, task_id: str):
        if not self.is_running:
            raise RuntimeError("Execution Engine is not running")
        async with self._lifecycle_lock:
            if not self.is_running:
                raise RuntimeError("Execution Engine is not running")
            await self._enqueue_task(task_id)

    async def _fail_queued_task(self, task_id: str, error: str):
        task = await self._db(task_manager.get_task, task_id)
        if task is not None and task.status == "queued":
            await self._db(task_manager.update_status, task_id, "failed", error=error)

    @staticmethod
    def _validate_required_capabilities(agent: Agent, task: Task) -> None:
        required = task.input.get("required_capabilities", [])
        if (
            not isinstance(required, list)
            or any(not isinstance(item, str) or not item.strip() for item in required)
        ):
            raise ValueError(
                "required_capabilities must be a list of non-empty strings"
            )
        if len(required) > MAX_CAPABILITIES:
            raise ValueError(
                f"required_capabilities cannot exceed {MAX_CAPABILITIES} entries"
            )
        if any(len(item.strip()) > MAX_CAPABILITY_LENGTH for item in required):
            raise ValueError(
                f"required capability names cannot exceed {MAX_CAPABILITY_LENGTH} characters"
            )

        available = {item.strip().casefold() for item in agent.capabilities}
        missing = {
            item.strip().casefold() for item in required
        } - available
        if missing:
            raise ValueError(
                "Assigned agent no longer supports required capabilities"
            )

    async def _worker(self, worker_id: int):
        while True:
            task_id = await self.queue.get()
            try:
                if task_id is None:
                    return
                await self._execute(task_id)
            except Exception:
                logger.exception("Execution worker %s failed for task %s", worker_id, task_id)
                if task_id is not None:
                    try:
                        await self._fail_queued_task(
                            task_id, "Unexpected internal execution engine error"
                        )
                    except Exception:
                        logger.exception("Could not mark task %s as failed", task_id)
            finally:
                if task_id is not None:
                    self.queued_task_ids.discard(task_id)
                self.queue.task_done()

    async def _execute(self, task_id: str):
        task = await self._db(task_manager.get_task, task_id)
        if task is None or task.status != "queued":
            return
        if not task.agent_id:
            await self._fail_queued_task(task_id, "Task has no assigned agent")
            return

        agent_id = task.agent_id
        lock = self.agent_locks.setdefault(agent_id, asyncio.Lock())
        async with lock:
            task = await self._db(task_manager.get_task, task_id)
            if task is None or task.status != "queued":
                return
            agent = await self._db(registry.get, agent_id)
            if agent is None:
                await self._fail_queued_task(task_id, "Assigned agent not found")
                return
            if agent.status != "idle":
                await self._fail_queued_task(task_id, "Assigned agent is not available")
                return
            try:
                self._validate_required_capabilities(agent, task)
            except ValueError as exc:
                await self._fail_queued_task(task_id, str(exc))
                return
            executor = executor_registry.get(agent_id)
            if executor is None:
                await self._fail_queued_task(task_id, "No executor registered for this agent")
                return

            execution_id = None
            agent_marked_running = False
            try:
                execution_id = await self._db(execution_history.create, task_id, agent_id)
                await self._db(registry.update_status, agent_id, "running")
                agent_marked_running = True
                await self._db(task_manager.update_status, task_id, "running")
                task = await self._db(task_manager.get_task, task_id)
                if task is None:
                    raise RuntimeError("Task disappeared during execution")
                try:
                    result = await asyncio.wait_for(
                        executor(agent, task),
                        timeout=self.executor_timeout_seconds,
                    )
                except TimeoutError as exc:
                    raise TimeoutError(
                        f"Executor timed out after {self.executor_timeout_seconds:g} seconds"
                    ) from exc
                if not isinstance(result, (dict, ExecutionResult)):
                    raise TypeError("Agent executor must return a dictionary or ExecutionResult")
                validated_result = ExecutionResult.model_validate(result)
                if not validated_result.success:
                    raise RuntimeError(
                        validated_result.summary or "Executor reported an unsuccessful result"
                    )
                normalized_result = validated_result.model_dump(
                    mode="json", exclude_unset=True
                )
                await self._db(
                    execution_history.complete_task_execution,
                    task_id, execution_id, normalized_result
                )
            except asyncio.CancelledError:
                if execution_id is not None:
                    try:
                        await self._db(
                            execution_history.cancel_task_execution,
                            task_id,
                            execution_id,
                            "Execution cancelled"
                        )
                    except Exception:
                        logger.exception(
                            "Could not persist cancellation for task %s / execution %s",
                            task_id, execution_id
                        )
                raise
            except Exception as exc:
                if execution_id is not None:
                    try:
                        await self._db(
                            execution_history.fail_task_execution,
                            task_id, execution_id, str(exc)
                        )
                    except Exception:
                        logger.exception(
                            "Could not persist failure for task %s / execution %s",
                            task_id, execution_id
                        )
                else:
                    try:
                        await self._fail_queued_task(task_id, str(exc))
                    except Exception:
                        logger.exception("Could not mark task %s as failed", task_id)
                logger.exception("Task %s execution failed", task_id)
            finally:
                if agent_marked_running:
                    try:
                        current_agent = await self._db(registry.get, agent_id)
                        if current_agent is not None and current_agent.status == "running":
                            await self._db(registry.update_status, agent_id, "idle")
                    except Exception:
                        logger.exception("Could not reset agent %s to idle", agent_id)


execution_engine = ExecutionEngine(max_workers=2)
