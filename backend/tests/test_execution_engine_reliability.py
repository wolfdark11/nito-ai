import asyncio
from uuid import uuid4

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_start_recovers_interrupted_task_and_history():
    agent_id = f"nito-recovery-test-agent-{uuid4()}"
    task_id = None
    engine = ExecutionEngine(max_workers=1)

    try:
        registry.register(Agent(id=agent_id, name="NITO Recovery Test Agent"))
        task = task_manager.create_task(
            TaskCreate(title="Interrupted Execution Recovery", agent_id=agent_id)
        )
        task_id = task.id
        task_manager.update_status(task_id, "queued")
        task_manager.update_status(task_id, "running")
        execution_id = execution_history.create(task_id, agent_id)
        registry.update_status(agent_id, "running")

        await engine.start()

        recovered_task = task_manager.get_task(task_id)
        history = execution_history.get_by_task(task_id)
        recovered_agent = registry.get(agent_id)

        assert recovered_task.status == "failed"
        assert recovered_task.error == "Execution interrupted by backend restart"
        assert len(history) == 1
        assert history[0]["id"] == execution_id
        assert history[0]["status"] == "failed"
        assert history[0]["completed_at"] is not None
        assert recovered_agent.status == "idle"
    finally:
        await engine.stop()

@pytest.mark.anyio
async def test_stop_rejects_new_tasks_while_draining():
    agent_id = f"nito-stop-test-agent-{uuid4()}"
    task_ids = []
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    release_executor = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await release_executor.wait()
        return {"success": True}

    try:
        registry.register(Agent(id=agent_id, name="NITO Stop Test Agent"))
        engine.register_executor(agent_id, waiting_executor)
        task = task_manager.create_task(
            TaskCreate(title="Stop Drain Existing Task", agent_id=agent_id)
        )
        task_ids.append(task.id)
        task_manager.update_status(task.id, "queued")
        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)

        stop_task = asyncio.create_task(engine.stop())
        await asyncio.sleep(0)

        second_task = task_manager.create_task(
            TaskCreate(title="Stop Drain Rejected Task", agent_id=agent_id)
        )
        task_ids.append(second_task.id)
        task_manager.update_status(second_task.id, "queued")

        with pytest.raises(RuntimeError, match="not running"):
            await engine.enqueue_task(second_task.id)

        release_executor.set()
        await asyncio.wait_for(stop_task, timeout=5)
        assert task_manager.get_task(task.id).status == "completed"
        assert task_manager.get_task(second_task.id).status == "queued"
    finally:
        release_executor.set()
        await engine.stop()

@pytest.mark.anyio
async def test_executor_cancellation_marks_task_and_history_cancelled():
    agent_id = f"nito-cancellation-test-agent-{uuid4()}"
    task_id = None
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    never_release = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await never_release.wait()
        return {"success": True}

    try:
        registry.register(Agent(id=agent_id, name="NITO Cancellation Test Agent"))
        engine.register_executor(agent_id, waiting_executor)
        task = task_manager.create_task(
            TaskCreate(title="Cancellation Persistence Test", agent_id=agent_id)
        )
        task_id = task.id
        task_manager.update_status(task_id, "queued")

        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)

        worker = engine.workers[0]
        worker.cancel()
        result = await asyncio.gather(worker, return_exceptions=True)

        assert isinstance(result[0], asyncio.CancelledError)

        cancelled_task = task_manager.get_task(task_id)
        history = execution_history.get_by_task(task_id)
        updated_agent = registry.get(agent_id)

        assert cancelled_task.status == "cancelled"
        assert cancelled_task.error == "Execution cancelled"
        assert len(history) == 1
        assert history[0]["status"] == "cancelled"
        assert history[0]["error"] == "Execution cancelled"
        assert history[0]["completed_at"] is not None
        assert updated_agent.status == "idle"
    finally:
        await engine.stop()


@pytest.mark.anyio
async def test_start_requeues_persisted_queued_task_after_restart():
    agent_id = f"nito-queued-recovery-test-agent-{uuid4()}"
    engine = ExecutionEngine(max_workers=1)

    async def successful_executor(agent, task):
        return {"success": True, "summary": "Recovered queued task completed"}

    try:
        registry.register(Agent(id=agent_id, name="NITO Queued Recovery Test Agent"))
        engine.register_executor(agent_id, successful_executor)
        task = task_manager.create_task(
            TaskCreate(title="Persisted Queued Task Recovery", agent_id=agent_id)
        )
        task_manager.update_status(task.id, "queued")

        # A fresh engine instance must rebuild its in-memory queue from SQLite.
        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        recovered_task = task_manager.get_task(task.id)
        history = execution_history.get_by_task(task.id)
        recovered_agent = registry.get(agent_id)

        assert recovered_task.status == "completed"
        assert recovered_task.result["success"] is True
        assert recovered_task.result["summary"] == "Recovered queued task completed"
        assert len(history) == 1
        assert history[0]["status"] == "completed"
        assert history[0]["completed_at"] is not None
        assert recovered_agent.status == "idle"
    finally:
        await engine.stop()


@pytest.mark.anyio
async def test_engine_can_restart_after_worker_is_cancelled():
    cancelled_agent_id = f"nito-restart-cancelled-agent-{uuid4()}"
    queued_agent_id = f"nito-restart-queued-agent-{uuid4()}"
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    never_release = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await never_release.wait()
        return {"success": True}

    async def successful_executor(agent, task):
        return {"success": True, "summary": "Task completed after engine restart"}

    try:
        registry.register(Agent(id=cancelled_agent_id, name="NITO Restart Cancellation Agent"))
        engine.register_executor(cancelled_agent_id, waiting_executor)
        cancelled = task_manager.create_task(
            TaskCreate(title="Cancel worker before engine restart", agent_id=cancelled_agent_id)
        )
        task_manager.update_status(cancelled.id, "queued")

        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)
        worker = engine.workers[0]
        worker.cancel()
        result = await asyncio.gather(worker, return_exceptions=True)
        assert isinstance(result[0], asyncio.CancelledError)
        assert task_manager.get_task(cancelled.id).status == "cancelled"

        registry.register(Agent(id=queued_agent_id, name="NITO Restart Queued Agent"))
        engine.register_executor(queued_agent_id, successful_executor)
        queued = task_manager.create_task(
            TaskCreate(title="Persisted task after cancelled worker", agent_id=queued_agent_id)
        )
        task_manager.update_status(queued.id, "queued")
        # Simulate work already waiting in memory when the only worker dies.
        await engine.enqueue_task(queued.id)

        await engine.stop()
        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        recovered = task_manager.get_task(queued.id)
        assert recovered.status == "completed"
        assert recovered.result["summary"] == "Task completed after engine restart"
    finally:
        never_release.set()
        await engine.stop()


@pytest.mark.anyio
async def test_stop_does_not_hang_if_last_worker_is_cancelled_while_draining():
    first_agent_id = f"nito-stop-race-first-agent-{uuid4()}"
    queued_agent_id = f"nito-stop-race-queued-agent-{uuid4()}"
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    never_release = asyncio.Event()
    stop_task = None

    async def waiting_executor(agent, task):
        executor_started.set()
        await never_release.wait()
        return {"success": True}

    async def successful_executor(agent, task):
        return {"success": True, "summary": "Recovered after stop race"}

    try:
        registry.register(Agent(id=first_agent_id, name="NITO Stop Race First Agent"))
        registry.register(Agent(id=queued_agent_id, name="NITO Stop Race Queued Agent"))
        engine.register_executor(first_agent_id, waiting_executor)
        engine.register_executor(queued_agent_id, successful_executor)
        await engine.start()

        first = task_manager.create_task(
            TaskCreate(title="Active task during stop race", agent_id=first_agent_id)
        )
        queued = task_manager.create_task(
            TaskCreate(title="Queued task during stop race", agent_id=queued_agent_id)
        )
        task_manager.update_status(first.id, "queued")
        task_manager.update_status(queued.id, "queued")
        await engine.enqueue_task(first.id)
        await asyncio.wait_for(executor_started.wait(), timeout=5)
        await engine.enqueue_task(queued.id)

        stop_task = asyncio.create_task(engine.stop())
        await asyncio.sleep(0)
        worker = engine.workers[0]
        worker.cancel()
        result = await asyncio.gather(worker, return_exceptions=True)
        assert isinstance(result[0], asyncio.CancelledError)

        await asyncio.wait_for(stop_task, timeout=5)
        assert task_manager.get_task(first.id).status == "cancelled"
        assert task_manager.get_task(queued.id).status == "queued"

        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=5)
        recovered = task_manager.get_task(queued.id)
        assert recovered.status == "completed"
        assert recovered.result["summary"] == "Recovered after stop race"
    finally:
        never_release.set()
        if stop_task is not None and not stop_task.done():
            stop_task.cancel()
            await asyncio.gather(stop_task, return_exceptions=True)
        await engine.stop()

@pytest.mark.anyio
async def test_cancelled_stop_caller_still_finishes_worker_shutdown():
    agent_id = f"nito-stop-caller-cancel-agent-{uuid4()}"
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    release_executor = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await release_executor.wait()
        return {"success": True, "summary": "Completed during shielded shutdown"}

    try:
        registry.register(Agent(id=agent_id, name="NITO Stop Caller Cancellation Agent"))
        engine.register_executor(agent_id, waiting_executor)
        task = task_manager.create_task(
            TaskCreate(title="Stop caller cancellation recovery", agent_id=agent_id)
        )
        task_manager.update_status(task.id, "queued")

        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)

        stop_task = asyncio.create_task(engine.stop())
        await asyncio.sleep(0)
        stop_task.cancel()
        release_executor.set()
        result = await asyncio.gather(stop_task, return_exceptions=True)

        assert isinstance(result[0], asyncio.CancelledError)
        assert engine.is_running is False
        assert engine.workers == []
        assert engine.queue.empty()
        assert task_manager.get_task(task.id).status == "completed"

        # A subsequent start must create exactly one fresh worker pool.
        await engine.start()
        assert len(engine.workers) == 1
        await engine.stop()
        assert engine.workers == []
    finally:
        release_executor.set()
        await engine.stop()


@pytest.mark.anyio
async def test_repeated_startup_cancellation_finishes_worker_cleanup_before_restart():
    active_agent_id = f"nito-startup-cancel-active-agent-{uuid4()}"
    queued_agent_id = f"nito-startup-cancel-queued-agent-{uuid4()}"
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    release_executor = asyncio.Event()
    second_enqueue_started = asyncio.Event()
    enqueue_count = 0
    startup_task = None
    restart_task = None
    original_enqueue = engine._enqueue_task

    async def waiting_executor(agent, task):
        executor_started.set()
        await release_executor.wait()
        return {"success": True, "summary": "Active startup task completed"}

    async def successful_executor(agent, task):
        executor_started.set()
        await release_executor.wait()
        return {"success": True, "summary": "Queued startup task recovered"}

    async def gated_enqueue(task_id):
        nonlocal enqueue_count
        enqueue_count += 1
        if enqueue_count == 2:
            second_enqueue_started.set()
            await asyncio.Event().wait()
        await original_enqueue(task_id)

    try:
        registry.register(Agent(id=active_agent_id, name="NITO Startup Cancellation Active Agent"))
        registry.register(Agent(id=queued_agent_id, name="NITO Startup Cancellation Queued Agent"))
        engine.register_executor(active_agent_id, waiting_executor)
        engine.register_executor(queued_agent_id, successful_executor)

        active = task_manager.create_task(
            TaskCreate(title="Active task during startup cancellation", agent_id=active_agent_id)
        )
        queued = task_manager.create_task(
            TaskCreate(title="Queued task during startup cancellation", agent_id=queued_agent_id)
        )
        task_manager.update_status(active.id, "queued")
        task_manager.update_status(queued.id, "queued")

        engine._enqueue_task = gated_enqueue
        startup_task = asyncio.create_task(engine.start())
        await asyncio.wait_for(executor_started.wait(), timeout=5)
        await asyncio.wait_for(second_enqueue_started.wait(), timeout=5)

        startup_task.cancel()
        await asyncio.sleep(0)
        startup_task.cancel()
        await asyncio.sleep(0)

        # A concurrent restart must wait for startup's cancelled worker pool to exit.
        restart_task = asyncio.create_task(engine.start())
        await asyncio.sleep(0)
        assert not startup_task.done()
        assert not restart_task.done()
        assert len(engine.workers) == 1

        release_executor.set()
        startup_result = await asyncio.gather(startup_task, return_exceptions=True)
        assert isinstance(startup_result[0], asyncio.CancelledError)

        engine._enqueue_task = original_enqueue
        await asyncio.wait_for(restart_task, timeout=5)
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        assert engine.is_running is True
        assert len(engine.workers) == 1
        assert task_manager.get_task(active.id).status == "completed"
        assert task_manager.get_task(queued.id).status == "completed"
    finally:
        release_executor.set()
        engine._enqueue_task = original_enqueue
        for task in (startup_task, restart_task):
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(
            *(task for task in (startup_task, restart_task) if task is not None),
            return_exceptions=True,
        )
        if engine.workers:
            for worker in engine.workers:
                if not worker.done():
                    worker.cancel()
            await asyncio.gather(*engine.workers, return_exceptions=True)
            engine.workers.clear()
        engine._drain_unconsumed_tasks()


@pytest.mark.anyio
async def test_repeated_stop_caller_cancellation_does_not_release_lifecycle_lock():
    agent_id = f"nito-repeated-stop-cancel-agent-{uuid4()}"
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    release_executor = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await release_executor.wait()
        return {"success": True, "summary": "Completed after repeated stop cancellation"}

    try:
        registry.register(Agent(id=agent_id, name="NITO Repeated Stop Cancellation Agent"))
        engine.register_executor(agent_id, waiting_executor)
        task = task_manager.create_task(
            TaskCreate(title="Repeated stop caller cancellation", agent_id=agent_id)
        )
        task_manager.update_status(task.id, "queued")

        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)

        stop_task = asyncio.create_task(engine.stop())
        await asyncio.sleep(0)
        stop_task.cancel()
        await asyncio.sleep(0)
        stop_task.cancel()
        await asyncio.sleep(0)

        # A concurrent start must remain blocked until the original worker pool exits.
        start_task = asyncio.create_task(engine.start())
        await asyncio.sleep(0)
        assert not start_task.done()
        assert not stop_task.done()

        release_executor.set()
        stop_result = await asyncio.gather(stop_task, return_exceptions=True)
        assert isinstance(stop_result[0], asyncio.CancelledError)
        await asyncio.wait_for(start_task, timeout=5)

        assert engine.is_running is True
        assert len(engine.workers) == 1
        assert task_manager.get_task(task.id).status == "completed"

        await engine.stop()
        assert engine.workers == []
    finally:
        release_executor.set()
        await engine.stop()
