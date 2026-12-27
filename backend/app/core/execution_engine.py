import asyncio
import logging
import math
from collections.abc import Awaitable, Callable

from app.agents.registry import Agent, registry
from app.core.capabilities import required_capabilities_from_input
from app.models.task import Task
from app.services.task_manager import task_manager
from app.executors.registry import executor_registry
from app.services.execution_history import execution_history
from app.models.execution import ExecutionResult
from app.executors.errors import RetryableExecutionError


logger = logging.getLogger(__name__)
AgentExecutor = Callable[[Agent, Task], Awaitable[dict | ExecutionResult]]


class ExecutionEngine:

    def __init__(self, max_workers: int = 2, executor_timeout_seconds: float = 60,
                 max_retries: int = 0, retry_delay_seconds: float = 0.25,
                 retry_backoff: float = 2, max_retry_delay_seconds: float = 5):
        if max_workers < 1:
            raise ValueError("max_workers must be at least 1")
        if (
            isinstance(executor_timeout_seconds, bool)
            or not isinstance(executor_timeout_seconds, (int, float))
            or not math.isfinite(executor_timeout_seconds)
            or executor_timeout_seconds <= 0
        ):
            raise ValueError("executor_timeout_seconds must be a finite positive number")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not 0 <= max_retries <= 10:
            raise ValueError("max_retries must be an integer between 0 and 10")
        for name, value, allow_zero in (
            ("retry_delay_seconds", retry_delay_seconds, True),
            ("retry_backoff", retry_backoff, False),
            ("max_retry_delay_seconds", max_retry_delay_seconds, True),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
                or (not allow_zero and value < 1)
            ):
                requirement = "non-negative" if allow_zero else "at least 1"
                raise ValueError(f"{name} must be a finite number {requirement}")
        self.max_workers = max_workers
        self.executor_timeout_seconds = float(executor_timeout_seconds)
        self.max_retries = max_retries
        self.retry_delay_seconds = float(retry_delay_seconds)
        self.retry_backoff = float(retry_backoff)
        self.max_retry_delay_seconds = float(max_retry_delay_seconds)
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
            running_tasks = await self._db(task_manager.list_all_tasks, "running")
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
                for task in await self._db(task_manager.list_all_tasks, "queued"):
                    await self._enqueue_task(task.id)
            except BaseException:
                self.is_running = False
                # Startup may itself be cancelled while queued tasks are being
                # restored. Keep cleanup alive and retain the lifecycle lock
                # until every worker has exited, even under repeated cancellation.
                shutdown_task = asyncio.create_task(self._shutdown_workers())
                while True:
                    try:
                        await asyncio.shield(shutdown_task)
                        break
                    except asyncio.CancelledError:
                        continue
                await shutdown_task
                raise

    async def stop(self):
        async with self._lifecycle_lock:
            if not self.is_running:
                return
            self.is_running = False
            shutdown_task = asyncio.create_task(self._shutdown_workers())
            caller_cancelled = False
            while True:
                try:
                    await asyncio.shield(shutdown_task)
                    break
                except asyncio.CancelledError:
                    # Repeated cancellation must not release the lifecycle lock
                    # while the worker pool is still shutting down.
                    caller_cancelled = True
                    if shutdown_task.done():
                        break

            # Retrieve any shutdown exception before propagating caller cancellation.
            await shutdown_task
            if caller_cancelled:
                raise asyncio.CancelledError

    async def _shutdown_workers(self):
        await self._wait_for_queue_drain()
        for _ in self.workers:
            await self.queue.put(None)
        await asyncio.gather(*self.workers, return_exceptions=True)
        self.workers.clear()
        self._discard_unconsumed_shutdown_signals()

    def _drain_unconsumed_tasks(self):
        # No worker remains to consume these in-memory queue entries. Their
        # authoritative queued state stays in SQLite for the next start().
        while True:
            try:
                task_id = self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            else:
                if task_id is not None:
                    self.queued_task_ids.discard(task_id)
                self.queue.task_done()

    async def _wait_for_queue_drain(self):
        # Monitor worker exits while waiting: the last worker can be cancelled
        # after stop() begins, leaving queue.join() with no consumer.
        join_task = asyncio.create_task(self.queue.join())
        try:
            while not join_task.done():
                live_workers = [worker for worker in self.workers if not worker.done()]
                if not live_workers:
                    self._drain_unconsumed_tasks()
                    break
                await asyncio.wait(
                    [join_task, *live_workers],
                    return_when=asyncio.FIRST_COMPLETED,
                )
            await join_task
        finally:
            if not join_task.done():
                join_task.cancel()
                await asyncio.gather(join_task, return_exceptions=True)

    def _discard_unconsumed_shutdown_signals(self):
        # A worker may have been cancelled before consuming its shutdown sentinel.
        # The queue is fully drained before sentinels are added, so any remaining
        # items here are stale sentinels that must not poison a later start().
        while True:
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            else:
                self.queue.task_done()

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
        required = required_capabilities_from_input(task.input)
        available = {item.strip().casefold() for item in agent.capabilities}
        missing = required - available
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
                await self._db(registry.update_status, agent_id, "running")
                agent_marked_running = True
                await self._db(task_manager.update_status, task_id, "running")
                task = await self._db(task_manager.get_task, task_id)
                if task is None:
                    raise RuntimeError("Task disappeared during execution")

                for attempt in range(self.max_retries + 1):
                    execution_id = None
                    execution_id = await self._db(
                        execution_history.create, task_id, agent_id
                    )
                    try:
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
                            raise TypeError(
                                "Agent executor must return a dictionary or ExecutionResult"
                            )
                        validated_result = ExecutionResult.model_validate(result)
                        if not validated_result.success:
                            raise RuntimeError(
                                validated_result.summary
                                or "Executor reported an unsuccessful result"
                            )
                        normalized_result = validated_result.model_dump(
                            mode="json", exclude_unset=True
                        )
                        await self._db(
                            execution_history.complete_task_execution,
                            task_id, execution_id, normalized_result
                        )
                        return
                    except (RetryableExecutionError, TimeoutError) as exc:
                        if attempt < self.max_retries:
                            delay = min(
                                self.retry_delay_seconds, self.max_retry_delay_seconds
                            )
                            for _ in range(attempt):
                                delay = min(
                                    delay * self.retry_backoff,
                                    self.max_retry_delay_seconds,
                                )
                            if delay > 0:
                                await asyncio.sleep(delay)
                            recorded = await self._db(
                                execution_history.fail, execution_id, str(exc)
                            )
                            if not recorded:
                                raise RuntimeError(
                                    "Could not record failed execution attempt"
                                ) from exc
                            execution_id = None
                            logger.warning(
                                "Retrying task %s after attempt %s/%s: %s",
                                task_id, attempt + 1, self.max_retries + 1, exc
                            )
                            continue
                        await self._db(
                            execution_history.fail_task_execution,
                            task_id, execution_id, str(exc)
                        )
                        logger.error(
                            "Task %s exhausted retries after %s attempts",
                            task_id, attempt + 1
                        )
                        return
                    except Exception as exc:
                        await self._db(
                            execution_history.fail_task_execution,
                            task_id, execution_id, str(exc)
                        )
                        logger.exception("Task %s execution failed", task_id)
                        return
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
                else:
                    try:
                        current_task = await self._db(task_manager.get_task, task_id)
                        if current_task is not None and current_task.status == "running":
                            await self._db(task_manager.update_status, task_id, "cancelled")
                    except Exception:
                        logger.exception("Could not persist cancellation for task %s", task_id)
                raise
            except Exception as exc:
                try:
                    if execution_id is not None:
                        await self._db(
                            execution_history.fail_task_execution,
                            task_id, execution_id, str(exc)
                        )
                    else:
                        current_task = await self._db(task_manager.get_task, task_id)
                        if current_task is not None and current_task.status in {"queued", "running"}:
                            await self._db(
                                task_manager.update_status, task_id, "failed", error=str(exc)
                            )
                except Exception:
                    logger.exception("Could not persist unexpected failure for task %s", task_id)
                logger.exception("Task %s execution setup failed", task_id)
            finally:
                if agent_marked_running:
                    try:
                        current_agent = await self._db(registry.get, agent_id)
                        if current_agent is not None and current_agent.status == "running":
                            await self._db(registry.update_status, agent_id, "idle")
                    except Exception:
                        logger.exception("Could not reset agent %s to idle", agent_id)


execution_engine = ExecutionEngine(max_workers=2)
