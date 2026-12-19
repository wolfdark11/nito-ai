
import asyncio
from collections.abc import Awaitable, Callable

from app.agents.registry import Agent, registry
from app.models.task import Task
from app.services.task_manager import task_manager
from app.executors.registry import executor_registry
from app.services.execution_history import execution_history


AgentExecutor = Callable[
    [Agent, Task],
    Awaitable[dict]
]


class ExecutionEngine:

    def __init__(self, max_workers: int = 2):
        if max_workers < 1:
            raise ValueError("max_workers must be at least 1")

        self.max_workers = max_workers

        self.queue = asyncio.Queue()
        self.workers = []

        self.agent_locks: dict[str, asyncio.Lock] = {}

        self.queued_task_ids = set()
        self.is_running = False

    def register_executor(
        self,
        agent_id: str,
        executor: AgentExecutor
    ):
        executor_registry.register(agent_id, executor)

    async def _db(self, function, *args, **kwargs):
        return await asyncio.to_thread(
            lambda: function(*args, **kwargs)
        )

    async def start(self):
        if self.is_running:
            return

        self.is_running = True

        running_tasks = await self._db(
            task_manager.list_tasks,
            "running"
        )

        for task in running_tasks:
            await self._db(
                task_manager.update_status,
                task.id,
                "failed",
                error="Execution interrupted by backend restart"
            )

        agents = await self._db(registry.list_all)

        for agent in agents:
            if agent.status == "running":
                await self._db(
                    registry.update_status,
                    agent.id,
                    "idle"
                )

        self.workers = [
            asyncio.create_task(
                self._worker(index)
            )
            for index in range(self.max_workers)
        ]

        queued_tasks = await self._db(
            task_manager.list_tasks,
            "queued"
        )

        for task in queued_tasks:
            await self.enqueue_task(task.id)

    async def stop(self):
        if not self.is_running:
            return

        await self.queue.join()

        for _ in self.workers:
            await self.queue.put(None)

        await asyncio.gather(*self.workers)

        self.workers.clear()
        self.is_running = False

    async def enqueue_task(self, task_id: str):
        if not self.is_running:
            raise RuntimeError(
                "Execution Engine is not running"
            )

        if task_id in self.queued_task_ids:
            return

        task = await self._db(
            task_manager.get_task,
            task_id
        )

        if task is None:
            raise ValueError("Task not found")

        if task.status != "queued":
            raise ValueError(
                "Only queued tasks can be executed"
            )

        self.queued_task_ids.add(task_id)
        await self.queue.put(task_id)

    async def _worker(self, worker_id: int):
        while True:
            task_id = await self.queue.get()

            try:
                if task_id is None:
                    return

                await self._execute(task_id)

            except Exception as exc:
                print(
                    f"Worker {worker_id} error: {exc}"
                )

            finally:
                if task_id is not None:
                    self.queued_task_ids.discard(task_id)

                self.queue.task_done()

    async def _execute(self, task_id: str):

        task = await self._db(
            task_manager.get_task,
            task_id
        )

        if task is None or task.status != "queued":
            return

        if not task.agent_id:
            await self._db(
                task_manager.update_status,
                task_id,
                "failed",
                error="Task has no assigned agent"
            )
            return

        agent_id = task.agent_id

        lock = self.agent_locks.setdefault(
            agent_id,
            asyncio.Lock()
        )

        async with lock:

            task = await self._db(
                task_manager.get_task,
                task_id
            )

            if task is None or task.status != "queued":
                return

            agent = await self._db(
                registry.get,
                agent_id
            )

            if agent is None:
                await self._db(
                    task_manager.update_status,
                    task_id,
                    "failed",
                    error="Assigned agent not found"
                )
                return

            if agent.status != "idle":
                await self._db(
                    task_manager.update_status,
                    task_id,
                    "failed",
                    error="Assigned agent is not available"
                )
                return

            executor = executor_registry.get(agent_id)

            if executor is None:
                await self._db(
                    task_manager.update_status,
                    task_id,
                    "failed",
                    error="No executor registered for this agent"
                )
                return

            execution_id = await self._db(
                execution_history.create,
                task_id,
                agent_id
            )

            await self._db(
                registry.update_status,
                agent_id,
                "running"
            )

            await self._db(
                task_manager.update_status,
                task_id,
                "running"
            )

            task = await self._db(
                task_manager.get_task,
                task_id
            )

            if task is None:
                error = "Task disappeared during execution"

                await self._db(
                    execution_history.fail,
                    execution_id,
                    error
                )

                raise RuntimeError(error)

            try:
                result = await executor(agent, task)

                if not isinstance(result, dict):
                    raise TypeError(
                        "Agent executor must return a dictionary"
                    )

                await self._db(
                    task_manager.update_status,
                    task_id,
                    "completed",
                    result=result
                )

                await self._db(
                    execution_history.complete,
                    execution_id,
                    result
                )

            except Exception as exc:

                await self._db(
                    task_manager.update_status,
                    task_id,
                    "failed",
                    error=str(exc)
                )

                await self._db(
                    execution_history.fail,
                    execution_id,
                    str(exc)
                )

            finally:
                current_agent = await self._db(
                    registry.get,
                    agent_id
                )

                if (
                    current_agent is not None
                    and current_agent.status == "running"
                ):
                    await self._db(
                        registry.update_status,
                        agent_id,
                        "idle"
                    )


execution_engine = ExecutionEngine(max_workers=2)
