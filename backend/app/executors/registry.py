
from collections.abc import Awaitable, Callable

from app.agents.registry import Agent
from app.models.task import Task
from app.models.execution import ExecutionResult


AgentExecutor = Callable[[Agent, Task], Awaitable[dict | ExecutionResult]]


class ExecutorRegistry:
    def __init__(self):
        self._executors: dict[str, AgentExecutor] = {}

    def register(
        self,
        agent_id: str,
        executor: AgentExecutor,
    ) -> None:
        if not agent_id:
            raise ValueError("agent_id cannot be empty")

        if not callable(executor):
            raise TypeError("executor must be callable")

        self._executors[agent_id] = executor

    def get(self, agent_id: str) -> AgentExecutor | None:
        return self._executors.get(agent_id)

    def unregister(self, agent_id: str) -> bool:
        return self._executors.pop(agent_id, None) is not None

    def list_registered(self) -> list[str]:
        return list(self._executors.keys())


executor_registry = ExecutorRegistry()
