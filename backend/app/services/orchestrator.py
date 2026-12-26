import asyncio

from app.agents.registry import Agent, AgentRegistry, registry
from app.executors.registry import ExecutorRegistry, executor_registry
from app.models.task import Task, TaskCreate
from app.core.execution_engine import ExecutionEngine, execution_engine
from app.services.task_manager import TaskManager, task_manager


class OrchestrationError(Exception):
    """Raised when a task cannot be assigned to an eligible agent."""


class AgentOrchestrator:
    """Deterministically assigns tasks to idle agents with registered executors."""

    def __init__(
        self,
        agent_registry: AgentRegistry = registry,
        executors: ExecutorRegistry = executor_registry,
        tasks: TaskManager = task_manager,
        engine: ExecutionEngine = execution_engine,
    ):
        self.agent_registry = agent_registry
        self.executors = executors
        self.tasks = tasks
        self.engine = engine
        self._dispatch_lock = asyncio.Lock()

    async def _db(self, function, *args):
        return await asyncio.to_thread(function, *args)

    async def _select_agent(self, requested_agent_id: str | None) -> Agent:
        agents, queued_tasks = await asyncio.gather(
            self._db(self.agent_registry.list_all),
            self._db(self.tasks.list_tasks, "queued"),
        )
        reserved_agent_ids = {
            task.agent_id for task in queued_tasks if task.agent_id
        }

        if requested_agent_id:
            agent = next(
                (item for item in agents if item.id == requested_agent_id),
                None,
            )
            if agent is None:
                raise OrchestrationError("Requested agent was not found")
            if agent.status != "idle":
                raise OrchestrationError("Requested agent is not idle")
            if agent.id in reserved_agent_ids:
                raise OrchestrationError("Requested agent already has a queued task")
            if self.executors.get(agent.id) is None:
                raise OrchestrationError("Requested agent has no registered executor")
            return agent

        for agent in agents:
            if (
                agent.status == "idle"
                and agent.id not in reserved_agent_ids
                and self.executors.get(agent.id) is not None
            ):
                return agent

        raise OrchestrationError("No eligible idle agent with a registered executor")

    async def dispatch(self, data: TaskCreate) -> Task:
        async with self._dispatch_lock:
            agent = await self._select_agent(data.agent_id)
            assigned_data = data.model_copy(update={"agent_id": agent.id})
            task = await self._db(self.tasks.create_task, assigned_data)
            queued = False

            try:
                await self._db(self.tasks.update_status, task.id, "queued")
                queued = True
                await self.engine.enqueue_task(task.id)
            except BaseException:
                if queued:
                    try:
                        await self._db(self.tasks.update_status, task.id, "cancelled")
                    except Exception:
                        # Preserve the original dispatch error; startup recovery
                        # and task diagnostics can handle any exceptional DB issue.
                        pass
                else:
                    try:
                        await self._db(self.tasks.delete_task, task.id)
                    except Exception:
                        pass
                raise

            return await self._db(self.tasks.get_task, task.id)


orchestrator = AgentOrchestrator()
