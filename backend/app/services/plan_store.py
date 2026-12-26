import json
import sqlite3
from datetime import datetime, timezone

from app.core.database import database
from app.models.plan import ExecutionPlan, StoredExecutionPlan


class PlanStore:
    """Persist validated plans in a non-executable approval-pending state."""

    def create(self, plan: ExecutionPlan) -> StoredExecutionPlan:
        created_at = datetime.now(timezone.utc)
        try:
            with database.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO orchestration_plans (
                        plan_id, plan_json, status, created_at
                    )
                    VALUES (?, ?, 'pending_approval', ?)
                    """,
                    (
                        plan.plan_id,
                        plan.model_dump_json(),
                        created_at.isoformat(),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Plan ID already exists") from exc

        return StoredExecutionPlan(
            plan=plan,
            status="pending_approval",
            created_at=created_at,
        )

    def get(self, plan_id: str) -> StoredExecutionPlan | None:
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT plan_json, status, created_at
                FROM orchestration_plans
                WHERE plan_id = ?
                """,
                (plan_id,),
            ).fetchone()

        if row is None:
            return None

        return StoredExecutionPlan(
            plan=ExecutionPlan.model_validate_json(row["plan_json"]),
            status=row["status"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )


plan_store = PlanStore()
