import asyncio

from app.agents.registry import (
    MAX_CAPABILITIES,
    MAX_CAPABILITY_LENGTH,
    Agent,
    AgentRegistry,
    registry,
)
from app.executors.registry import ExecutorRegistry, executor_registry
from app.models.task import Task, TaskCreate
from app.core.execution_engine import ExecutionEngine, execution_engine
from app.services.task_manager import TaskManager, task_manager


class OrchestrationError(Exception):
    """Raised when a task cannot be assigned to an eligible agent."""


ACTION_REQUIRED_CAPABILITIES = {
    "asset_inventory": "asset_inventory",
    "configuration_audit": "configuration_audit",
    "network_audit": "network_audit",
    "web_application_audit": "web_application_audit",
    "web_security_headers": "web_security_headers",
    "report_generation": "report_generation",
}


class AgentOrchestrator:
    """Assigns tasks to idle agents whose capabilities satisfy task requirements."""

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

    @staticmethod
    def _required_capabilities(data: TaskCreate) -> set[str]:
        raw = data.input.get("required_capabilities", [])
        if (
            not isinstance(raw, list)
            or any(not isinstance(item, str) or not item.strip() for item in raw)
        ):
            raise OrchestrationError(
                "required_capabilities must be a list of non-empty strings"
            )
        if len(raw) > MAX_CAPABILITIES:
            raise OrchestrationError(
                f"required_capabilities cannot exceed {MAX_CAPABILITIES} entries"
            )
        if any(len(item.strip()) > MAX_CAPABILITY_LENGTH for item in raw):
            raise OrchestrationError(
                f"required capability names cannot exceed {MAX_CAPABILITY_LENGTH} characters"
            )
        required = {item.strip().casefold() for item in raw}

        if "action" in data.input:
            action = data.input["action"]
            if not isinstance(action, str) or not action.strip():
                raise OrchestrationError("action must be a non-empty string")
            action_capability = ACTION_REQUIRED_CAPABILITIES.get(
                action.strip().casefold()
            )
            if action_capability is None:
                raise OrchestrationError("Unsupported task action")
            required.add(action_capability)

        return required

    @staticmethod
    def _supports(agent: Agent, required: set[str]) -> bool:
        available = {item.strip().casefold() for item in agent.capabilities}
        return required.issubset(available)

    async def _select_agent(
        self,
        requested_agent_id: str | None,
        required_capabilities: set[str],
    ) -> Agent:
        agents, queued_tasks = await asyncio.gather(
            self._db(self.agent_registry.list_all),
            self._db(self.tasks.list_all_tasks, "queued"),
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
            if not self._supports(agent, required_capabilities):
                raise OrchestrationError(
                    "Requested agent does not support required capabilities"
                )
            return agent

        for agent in agents:
            if (
                agent.status == "idle"
                and agent.id not in reserved_agent_ids
                and self.executors.get(agent.id) is not None
                and self._supports(agent, required_capabilities)
            ):
                return agent

        raise OrchestrationError(
            "No eligible idle agent with the required capabilities and a registered executor"
        )

    async def dispatch(self, data: TaskCreate) -> Task:
        async with self._dispatch_lock:
            required_capabilities = self._required_capabilities(data)
            agent = await self._select_agent(
                data.agent_id,
                required_capabilities,
            )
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
                        pass
                else:
                    try:
                        await self._db(self.tasks.delete_task, task.id)
                    except Exception:
                        pass
                raise

            return await self._db(self.tasks.get_task, task.id)

    async def dispatch_existing_task(self, task_id: str) -> Task:
        """Assign and enqueue a materialized task idempotently."""
        async with self._dispatch_lock:
            task = await self._db(self.tasks.get_task, task_id)
            if task is None:
                raise OrchestrationError("Materialized task was not found")
            if task.status in {"queued", "running"}:
                return task
            if task.status != "pending":
                raise OrchestrationError("Only pending materialized tasks can be dispatched")

            task_data = TaskCreate(
                title=task.title,
                description=task.description,
                agent_id=task.agent_id,
                input=task.input,
            )
            required_capabilities = self._required_capabilities(task_data)
            agent = await self._select_agent(task.agent_id, required_capabilities)

            try:
                assigned = await self._db(self.tasks.assign_agent, task_id, agent.id)
            except ValueError:
                current = await self._db(self.tasks.get_task, task_id)
                if current is None:
                    raise OrchestrationError(
                        "Materialized task disappeared during assignment"
                    )
                if current.status in {"queued", "running"}:
                    return current
                if current.status != "pending" or not current.agent_id:
                    raise
                agent = await self._select_agent(
                    current.agent_id,
                    required_capabilities,
                )
                assigned = current

            if assigned is None:
                raise OrchestrationError("Materialized task disappeared during assignment")

            queued = False
            try:
                try:
                    updated = await self._db(self.tasks.update_status, task_id, "queued")
                except ValueError:
                    current = await self._db(self.tasks.get_task, task_id)
                    if current is not None and current.status in {"queued", "running"}:
                        return current
                    raise

                if updated is None:
                    raise OrchestrationError("Materialized task disappeared before queueing")
                queued = True
                await self.engine.enqueue_task(task_id)
            except BaseException:
                if queued:
                    try:
                        await self._db(self.tasks.update_status, task_id, "cancelled")
                    except Exception:
                        pass
                raise

            return await self._db(self.tasks.get_task, task_id)



orchestrator = AgentOrchestrator()
