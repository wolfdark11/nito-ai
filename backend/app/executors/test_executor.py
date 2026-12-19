
from app.agents.registry import Agent
from app.models.task import Task


async def execute_test_task(agent: Agent, task: Task) -> dict:
    """
    A simple asynchronous executor for testing NITO AI.
    No real security operations are performed.
    """

    if task.agent_id and task.agent_id != agent.id:
        raise ValueError("Task does not belong to this agent")

    return {
        "success": True,
        "executor": "test_executor",
        "agent": {
            "id": agent.id,
            "name": agent.name,
        },
        "task": {
            "id": task.id,
            "title": task.title,
            "status": task.status,
        },
        "message": "Test task executed successfully."
    }
