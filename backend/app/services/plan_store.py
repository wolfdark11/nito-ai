import sqlite3
from datetime import datetime, timezone

from app.core.database import database
from app.models.plan import (
    ExecutionPlan,
    PlanApprovalRecord,
    StoredExecutionPlan,
)


class PlanStore:
    """Persist plans and immutable human-approval audit records."""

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
                SELECT
                    p.plan_json,
                    p.created_at,
                    a.approved_by,
                    a.approval_note,
                    a.approved_at
                FROM orchestration_plans AS p
                LEFT JOIN plan_approvals AS a ON a.plan_id = p.plan_id
                WHERE p.plan_id = ?
                """,
                (plan_id,),
            ).fetchone()

        if row is None:
            return None

        approval = None
        status = "pending_approval"
        if row["approved_by"] is not None:
            status = "approved"
            approval = PlanApprovalRecord(
                approved_by=row["approved_by"],
                approval_note=row["approval_note"],
                approved_at=datetime.fromisoformat(row["approved_at"]),
            )

        return StoredExecutionPlan(
            plan=ExecutionPlan.model_validate_json(row["plan_json"]),
            status=status,
            created_at=datetime.fromisoformat(row["created_at"]),
            approval=approval,
            requires_human_approval=status != "approved",
            executable=False,
        )

    def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[StoredExecutionPlan]:
        """Return a bounded page of persisted plans and their approval state."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Plan list limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Plan list offset must be between 0 and 10000")

        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    p.plan_json,
                    p.created_at,
                    a.approved_by,
                    a.approval_note,
                    a.approved_at
                FROM orchestration_plans AS p
                LEFT JOIN plan_approvals AS a ON a.plan_id = p.plan_id
                ORDER BY p.created_at DESC, p.plan_id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

        plans = []
        for row in rows:
            approval = None
            status = "pending_approval"
            if row["approved_by"] is not None:
                status = "approved"
                approval = PlanApprovalRecord(
                    approved_by=row["approved_by"],
                    approval_note=row["approval_note"],
                    approved_at=datetime.fromisoformat(row["approved_at"]),
                )

            plans.append(
                StoredExecutionPlan(
                    plan=ExecutionPlan.model_validate_json(row["plan_json"]),
                    status=status,
                    created_at=datetime.fromisoformat(row["created_at"]),
                    approval=approval,
                    requires_human_approval=status != "approved",
                    executable=False,
                )
            )
        return plans

    def approve(
        self,
        plan_id: str,
        approved_by: str,
        approval_note: str,
    ) -> StoredExecutionPlan:
        approved_at = datetime.now(timezone.utc)
        try:
            with database.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT plan_json FROM orchestration_plans WHERE plan_id = ?",
                    (plan_id,),
                ).fetchone()
                if row is None:
                    raise LookupError("Plan not found")

                plan = ExecutionPlan.model_validate_json(row["plan_json"])
                if not plan.authorization_confirmed:
                    raise ValueError(
                        "Plan authorization must be explicitly confirmed before approval"
                    )

                conn.execute(
                    """
                    INSERT INTO plan_approvals (
                        plan_id, approved_by, approval_note, approved_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        plan_id,
                        approved_by,
                        approval_note,
                        approved_at.isoformat(),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Plan has already been approved") from exc

        stored = self.get(plan_id)
        if stored is None:
            raise RuntimeError("Approved plan could not be reloaded")
        return stored


plan_store = PlanStore()
