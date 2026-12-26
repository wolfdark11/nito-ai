import json
from datetime import datetime, timezone
from uuid import uuid4

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.models.session import PreparedPlanSession, PreparedSessionStep


class PlanSessionStore:
    """Prepare a persisted dependency snapshot without starting execution."""

    def create(self, plan_id: str) -> PreparedPlanSession:
        session_id = str(uuid4())
        created_at = datetime.now(timezone.utc)

        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT p.plan_json, a.plan_id AS approved_plan_id
                FROM orchestration_plans AS p
                LEFT JOIN plan_approvals AS a ON a.plan_id = p.plan_id
                WHERE p.plan_id = ?
                """,
                (plan_id,),
            ).fetchone()

            if row is None:
                raise LookupError("Plan not found")
            if row["approved_plan_id"] is None:
                raise PermissionError("Plan must be approved before session preparation")

            plan = ExecutionPlan.model_validate_json(row["plan_json"])
            conn.execute(
                """
                INSERT INTO orchestration_sessions (
                    session_id, plan_id, status, created_at
                )
                VALUES (?, ?, 'prepared', ?)
                """,
                (session_id, plan_id, created_at.isoformat()),
            )

            for position, step in enumerate(plan.steps):
                status = "ready" if not step.depends_on else "blocked"
                conn.execute(
                    """
                    INSERT INTO orchestration_session_steps (
                        session_id, step_id, position, title, action,
                        depends_on_json, status
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        step.id,
                        position,
                        step.title,
                        step.action,
                        json.dumps(step.depends_on),
                        status,
                    ),
                )

        session = self.get(session_id)
        if session is None:
            raise RuntimeError("Prepared session could not be reloaded")
        return session

    def list_for_plan(
        self,
        plan_id: str,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> list[PreparedPlanSession] | None:
        """Return a bounded newest-first page of persisted sessions for a plan.

        None distinguishes an unknown plan from a known plan with no sessions.
        """
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Session list limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Session list offset must be between 0 and 10000")

        with database.connect() as conn:
            plan = conn.execute(
                "SELECT plan_id FROM orchestration_plans WHERE plan_id = ?",
                (plan_id,),
            ).fetchone()
            if plan is None:
                return None
            rows = conn.execute(
                """
                SELECT session_id
                FROM orchestration_sessions
                WHERE plan_id = ?
                ORDER BY created_at DESC, session_id DESC
                LIMIT ? OFFSET ?
                """,
                (plan_id, limit, offset),
            ).fetchall()

        sessions = []
        for row in rows:
            session = self.get(row["session_id"])
            if session is not None:
                sessions.append(session)
        return sessions

    def get(self, session_id: str) -> PreparedPlanSession | None:
        with database.connect() as conn:
            session_row = conn.execute(
                """
                SELECT session_id, plan_id, status, created_at
                FROM orchestration_sessions
                WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()

            if session_row is None:
                return None

            step_rows = conn.execute(
                """
                SELECT step_id, title, action, depends_on_json, status
                FROM orchestration_session_steps
                WHERE session_id = ?
                ORDER BY position
                """,
                (session_id,),
            ).fetchall()

        steps = [
            PreparedSessionStep(
                step_id=row["step_id"],
                title=row["title"],
                action=row["action"],
                depends_on=json.loads(row["depends_on_json"]),
                status=row["status"],
            )
            for row in step_rows
        ]

        return PreparedPlanSession(
            session_id=session_row["session_id"],
            plan_id=session_row["plan_id"],
            status=session_row["status"],
            created_at=datetime.fromisoformat(session_row["created_at"]),
            steps=steps,
            ready_step_ids=[step.step_id for step in steps if step.status == "ready"],
            execution_started=False,
        )


plan_session_store = PlanSessionStore()
