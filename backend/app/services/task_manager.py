import json
import sqlite3

from datetime import datetime, timezone

from app.core.database import database
from app.core.error_sanitizer import sanitize_error_message
from app.core.payload_validation import validate_json_payload
from app.models.task import Task, TaskCreate, TaskStatus


class TaskManager:

    TRANSITIONS = {
        "pending": {"queued", "cancelled"},
        "queued": {"running", "failed", "cancelled"},
        "running": {"completed", "failed", "cancelled"},
        "completed": set(),
        "failed": set(),
        "cancelled": set()
    }

    def _row_to_task(self, row):
        if row is None:
            return None

        return Task(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            agent_id=row["agent_id"],
            status=row["status"],
            input=json.loads(row["input"]),
            result=json.loads(row["result"])
                if row["result"] else None,
            error=row["error"],
            created_at=datetime.fromisoformat(row["created_at"]),
            started_at=datetime.fromisoformat(row["started_at"])
                if row["started_at"] else None,
            completed_at=datetime.fromisoformat(row["completed_at"])
                if row["completed_at"] else None
        )

    def create_task(self, data: TaskCreate) -> Task:

        task = Task(**data.model_dump())

        try:
            with database.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, title, description, agent_id,
                        status, input, result, error,
                        created_at, started_at, completed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task.id,
                        task.title,
                        task.description,
                        task.agent_id,
                        task.status,
                        json.dumps(task.input),
                        None,
                        None,
                        task.created_at.isoformat(),
                        None,
                        None
                    )
                )

        except sqlite3.IntegrityError as exc:
            raise ValueError(
                "Invalid agent_id or duplicate task ID"
            ) from exc

        return task

    def get_task(self, task_id: str) -> Task | None:

        with database.connect() as conn:
            row = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,)
            ).fetchone()

        return self._row_to_task(row)

    def is_orchestration_managed(self, task_id: str) -> bool:
        """Check the authoritative run-to-task mapping, not caller-controlled input."""
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT 1
                FROM orchestration_step_tasks
                WHERE task_id = ?
                LIMIT 1
                """,
                (task_id,),
            ).fetchone()
        return row is not None

    def cancel_before_execution(self, task_id: str) -> Task | None:
        """Atomically cancel only tasks that have not entered execution."""
        now = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                return None
            if row["status"] not in {"pending", "queued"}:
                raise ValueError("Only pending or queued tasks can be cancelled")

            cursor = conn.execute(
                """
                UPDATE tasks
                SET status = 'cancelled', completed_at = ?
                WHERE id = ? AND status IN ('pending', 'queued')
                """,
                (now, task_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Task changed before cancellation")
            updated = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
        return self._row_to_task(updated)

    def assign_agent(self, task_id: str, agent_id: str) -> Task | None:
        """Assign an agent only while a task is still pending."""
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status, agent_id FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()

            if row is None:
                return None
            if row["status"] != "pending":
                raise ValueError("Only pending tasks can be assigned")
            if row["agent_id"] not in (None, agent_id):
                raise ValueError("Task is already assigned to a different agent")

            cursor = conn.execute(
                """
                UPDATE tasks
                SET agent_id = ?
                WHERE id = ?
                  AND status = 'pending'
                  AND (agent_id IS NULL OR agent_id = ?)
                """,
                (agent_id, task_id, agent_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Task changed before agent assignment")
            updated = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()

        return self._row_to_task(updated)

    def list_tasks(
        self,
        status: TaskStatus | None = None,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Task]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Task list limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Task list offset must be between 0 and 10000")

        with database.connect() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM tasks
                    WHERE status = ?
                    ORDER BY created_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (status, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM tasks
                    ORDER BY created_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()

        return [self._row_to_task(row) for row in rows]

    def list_all_tasks(self, status: TaskStatus | None = None) -> list[Task]:
        """Return all matching tasks for trusted internal engine workflows."""
        with database.connect() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM tasks
                    WHERE status = ?
                    ORDER BY created_at DESC, id DESC
                    """,
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM tasks
                    ORDER BY created_at DESC, id DESC
                    """
                ).fetchall()
        return [self._row_to_task(row) for row in rows]

    def update_pending_input(
        self,
        task_id: str,
        updates: dict,
    ) -> Task | None:
        """Atomically enrich a pending task before it is queued for execution."""
        if not isinstance(updates, dict):
            raise ValueError("Task input updates must be an object")

        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                return None
            if row["status"] != "pending":
                raise ValueError("Only pending tasks can have their input updated")

            current_input = json.loads(row["input"])
            overlapping = set(current_input).intersection(updates)
            if overlapping:
                if all(current_input[key] == updates[key] for key in overlapping):
                    return self._row_to_task(row)
                raise ValueError("Task input update cannot replace existing fields")
            updated_input = {**current_input, **updates}
            validate_json_payload(updated_input, label="Task input")

            cursor = conn.execute(
                """
                UPDATE tasks
                SET input = ?
                WHERE id = ? AND status = 'pending'
                """,
                (json.dumps(updated_input), task_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Task changed before input update")
            updated = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()

        return self._row_to_task(updated)

    def update_status(
        self,
        task_id: str,
        status: TaskStatus,
        result: dict | None = None,
        error: str | None = None
    ) -> Task | None:

        now = datetime.now(timezone.utc).isoformat()

        with database.connect() as conn:
            # Serialize competing transitions before reading the current state.
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,)
            ).fetchone()

            if row is None:
                return None

            current_status = row["status"]

            if status not in self.TRANSITIONS[current_status]:
                raise ValueError(
                    f"Invalid transition: "
                    f"{current_status} -> {status}"
                )

            if result is not None and status != "completed":
                raise ValueError(
                    "Result can only be saved when task is completed"
                )

            if error is not None and status != "failed":
                raise ValueError(
                    "Error can only be saved when task is failed"
                )

            started_at = row["started_at"]
            completed_at = row["completed_at"]

            if status == "running":
                started_at = now

            if status in {"completed", "failed", "cancelled"}:
                completed_at = now

            updated_result = (
                json.dumps(result)
                if result is not None
                else row["result"]
            )

            updated_error = (
                sanitize_error_message(error)
                if error is not None
                else row["error"]
            )

            cursor = conn.execute(
                """
                UPDATE tasks
                SET status = ?,
                    result = ?,
                    error = ?,
                    started_at = ?,
                    completed_at = ?
                WHERE id = ? AND status = ?
                """,
                (
                    status,
                    updated_result,
                    updated_error,
                    started_at,
                    completed_at,
                    task_id,
                    current_status,
                )
            )
            if cursor.rowcount != 1:
                raise ValueError(
                    "Task status changed concurrently; reload before retrying"
                )

            updated_row = conn.execute(
                "SELECT * FROM tasks WHERE id = ?",
                (task_id,)
            ).fetchone()

        return self._row_to_task(updated_row)

    def delete_task(self, task_id: str) -> bool:

        with database.connect() as conn:

            row = conn.execute(
                "SELECT status FROM tasks WHERE id = ?",
                (task_id,)
            ).fetchone()

            if row is None:
                return False

            if row["status"] == "running":
                raise ValueError(
                    "Cannot delete a running task"
                )

            history_count = conn.execute(
                "SELECT COUNT(*) AS count FROM execution_history WHERE task_id = ?",
                (task_id,),
            ).fetchone()["count"]
            if history_count:
                raise ValueError(
                    "Cannot delete a task with execution history"
                )

            conn.execute(
                "DELETE FROM tasks WHERE id = ?",
                (task_id,)
            )

        return True


task_manager = TaskManager()
