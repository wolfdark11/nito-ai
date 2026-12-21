import json
from datetime import datetime, timezone
from uuid import uuid4

from app.core.database import database
from app.core.error_sanitizer import sanitize_error_message
from app.models.run import OrchestrationRun, OrchestrationRunStep


class OrchestrationScheduler:
    """Persist and advance a dependency-aware run state machine.

    This scheduler changes state only. It never creates tasks or invokes agents.
    """

    def create_run(self, session_id: str) -> OrchestrationRun:
        run_id = str(uuid4())
        now = datetime.now(timezone.utc).isoformat()

        with database.connect() as conn:
            session = conn.execute(
                """
                SELECT s.session_id, s.plan_id, a.plan_id AS approved_plan_id
                FROM orchestration_sessions AS s
                LEFT JOIN plan_approvals AS a ON a.plan_id = s.plan_id
                WHERE s.session_id = ?
                """,
                (session_id,),
            ).fetchone()

            if session is None:
                raise LookupError("Prepared session not found")
            if session["approved_plan_id"] is None:
                raise PermissionError("The session's plan is not approved")

            steps = conn.execute(
                """
                SELECT step_id, position, depends_on_json
                FROM orchestration_session_steps
                WHERE session_id = ?
                ORDER BY position
                """,
                (session_id,),
            ).fetchall()

            conn.execute(
                """
                INSERT INTO orchestration_session_runs (
                    run_id, session_id, status, created_at, updated_at
                )
                VALUES (?, ?, 'ready', ?, ?)
                """,
                (run_id, session_id, now, now),
            )

            for step in steps:
                dependencies = json.loads(step["depends_on_json"])
                conn.execute(
                    """
                    INSERT INTO orchestration_session_run_steps (
                        run_id, step_id, position, depends_on_json, status
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        step["step_id"],
                        step["position"],
                        step["depends_on_json"],
                        "ready" if not dependencies else "blocked",
                    ),
                )

        run = self.get_run(run_id)
        if run is None:
            raise RuntimeError("Created orchestration run could not be reloaded")
        return run

    def get_run(self, run_id: str) -> OrchestrationRun | None:
        with database.connect() as conn:
            run_row = conn.execute(
                """
                SELECT run_id, session_id, status, created_at, updated_at
                FROM orchestration_session_runs
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()

            if run_row is None:
                return None

            step_rows = conn.execute(
                """
                SELECT
                    s.step_id,
                    s.position,
                    s.depends_on_json,
                    s.status,
                    s.error,
                    m.task_id
                FROM orchestration_session_run_steps AS s
                LEFT JOIN orchestration_step_tasks AS m
                    ON m.run_id = s.run_id AND m.step_id = s.step_id
                WHERE s.run_id = ?
                ORDER BY s.position
                """,
                (run_id,),
            ).fetchall()

        steps = [
            OrchestrationRunStep(
                step_id=row["step_id"],
                position=row["position"],
                task_id=row["task_id"],
                depends_on=json.loads(row["depends_on_json"]),
                status=row["status"],
                error=(
                    sanitize_error_message(row["error"])
                    if row["error"] is not None
                    else None
                ),
            )
            for row in step_rows
        ]

        return OrchestrationRun(
            run_id=run_row["run_id"],
            session_id=run_row["session_id"],
            status=run_row["status"],
            created_at=datetime.fromisoformat(run_row["created_at"]),
            updated_at=datetime.fromisoformat(run_row["updated_at"]),
            steps=steps,
            ready_step_ids=[step.step_id for step in steps if step.status == "ready"],
        )

    def list_runs_for_session(
        self,
        session_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OrchestrationRun]:
        """Return a bounded page of persisted runs for a session."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Run list limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Run list offset must be between 0 and 10000")

        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id
                FROM orchestration_session_runs
                WHERE session_id = ?
                ORDER BY created_at DESC, run_id DESC
                LIMIT ? OFFSET ?
                """,
                (session_id, limit, offset),
            ).fetchall()

        runs = []
        for row in rows:
            run = self.get_run(row["run_id"])
            if run is not None:
                runs.append(run)
        return runs

    def claim_next_ready_step(self, run_id: str) -> OrchestrationRunStep | None:
        now = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            run = conn.execute(
                "SELECT status FROM orchestration_session_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if run is None:
                raise LookupError("Orchestration run not found")
            if run["status"] not in {"ready", "running"}:
                # A terminal run has no claimable work; claiming is an idempotent no-op.
                return None

            active = conn.execute(
                """
                SELECT step_id FROM orchestration_session_run_steps
                WHERE run_id = ? AND status = 'running'
                """,
                (run_id,),
            ).fetchone()
            if active is not None:
                return None

            step = conn.execute(
                """
                SELECT step_id, position, depends_on_json
                FROM orchestration_session_run_steps
                WHERE run_id = ? AND status = 'ready'
                ORDER BY position
                LIMIT 1
                """,
                (run_id,),
            ).fetchone()
            if step is None:
                return None

            conn.execute(
                """
                UPDATE orchestration_session_run_steps
                SET status = 'running'
                WHERE run_id = ? AND step_id = ? AND status = 'ready'
                """,
                (run_id, step["step_id"]),
            )
            conn.execute(
                """
                UPDATE orchestration_session_runs
                SET status = 'running', updated_at = ?
                WHERE run_id = ?
                """,
                (now, run_id),
            )

        return OrchestrationRunStep(
            step_id=step["step_id"],
            position=step["position"],
            depends_on=json.loads(step["depends_on_json"]),
            status="running",
        )

    @staticmethod
    def _begin_active_run_transition(conn, run_id: str) -> None:
        """Serialize a step transition and reject updates to terminal runs."""
        conn.execute("BEGIN IMMEDIATE")
        run = conn.execute(
            "SELECT status FROM orchestration_session_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if run is None:
            raise LookupError("Orchestration run not found")
        if run["status"] not in {"ready", "running"}:
            raise ValueError("Orchestration run is not active")

    def complete_step(self, run_id: str, step_id: str) -> OrchestrationRun:
        now = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            self._begin_active_run_transition(conn, run_id)
            cursor = conn.execute(
                """
                UPDATE orchestration_session_run_steps
                SET status = 'completed', error = NULL
                WHERE run_id = ? AND step_id = ? AND status = 'running'
                """,
                (run_id, step_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Only a running step can be completed")

            rows = conn.execute(
                """
                SELECT step_id, depends_on_json, status
                FROM orchestration_session_run_steps
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchall()
            completed = {row["step_id"] for row in rows if row["status"] == "completed"}

            for row in rows:
                if row["status"] != "blocked":
                    continue
                dependencies = set(json.loads(row["depends_on_json"]))
                if dependencies.issubset(completed):
                    conn.execute(
                        """
                        UPDATE orchestration_session_run_steps
                        SET status = 'ready'
                        WHERE run_id = ? AND step_id = ? AND status = 'blocked'
                        """,
                        (run_id, row["step_id"]),
                    )

            remaining = conn.execute(
                """
                SELECT COUNT(*) AS count
                FROM orchestration_session_run_steps
                WHERE run_id = ? AND status != 'completed'
                """,
                (run_id,),
            ).fetchone()["count"]
            run_status = "completed" if remaining == 0 else "running"
            conn.execute(
                """
                UPDATE orchestration_session_runs
                SET status = ?, updated_at = ?
                WHERE run_id = ?
                """,
                (run_status, now, run_id),
            )

        run = self.get_run(run_id)
        if run is None:
            raise LookupError("Orchestration run not found")
        return run

    def fail_step(self, run_id: str, step_id: str, error: str) -> OrchestrationRun:
        now = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            self._begin_active_run_transition(conn, run_id)
            cursor = conn.execute(
                """
                UPDATE orchestration_session_run_steps
                SET status = 'failed', error = ?
                WHERE run_id = ? AND step_id = ? AND status = 'running'
                """,
                (sanitize_error_message(error), run_id, step_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Only a running step can be failed")

            conn.execute(
                """
                UPDATE orchestration_session_run_steps
                SET status = 'skipped'
                WHERE run_id = ? AND status IN ('ready', 'blocked')
                """,
                (run_id,),
            )
            conn.execute(
                """
                UPDATE orchestration_session_runs
                SET status = 'failed', updated_at = ?
                WHERE run_id = ?
                """,
                (now, run_id),
            )

        run = self.get_run(run_id)
        if run is None:
            raise LookupError("Orchestration run not found")
        return run


orchestration_scheduler = OrchestrationScheduler()
