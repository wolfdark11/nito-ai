from datetime import datetime, timezone

from app.core.database import database
from app.core.execution_engine import execution_engine
from app.models.dashboard import (
    DashboardSummary,
    ExecutionEngineRuntime,
    RecentActivityItem,
)


def _status_counts(conn, table: str) -> dict[str, int]:
    rows = conn.execute(
        f"SELECT status, COUNT(*) AS count FROM {table} GROUP BY status"
    ).fetchall()
    counts = {row["status"]: row["count"] for row in rows}
    counts["total"] = sum(counts.values())
    return counts


class DashboardSummaryService:
    """Build a read-only operational summary from persisted NITO state."""

    def get_summary(self) -> DashboardSummary:
        with database.connect() as conn:
            agents = _status_counts(conn, "agents")
            tasks = _status_counts(conn, "tasks")
            runs = _status_counts(conn, "orchestration_session_runs")
            executions = _status_counts(conn, "execution_history")

            plan_rows = conn.execute(
                """
                SELECT
                    CASE
                        WHEN a.plan_id IS NULL THEN 'pending_approval'
                        ELSE 'approved'
                    END AS status,
                    COUNT(*) AS count
                FROM orchestration_plans AS p
                LEFT JOIN plan_approvals AS a ON a.plan_id = p.plan_id
                GROUP BY status
                """
            ).fetchall()
            plans = {row["status"]: row["count"] for row in plan_rows}
            plans["total"] = sum(plans.values())

        return DashboardSummary(
            generated_at=datetime.now(timezone.utc),
            agents=agents,
            tasks=tasks,
            plans=plans,
            runs=runs,
            executions=executions,
            execution_engine=ExecutionEngineRuntime(
                is_running=execution_engine.is_running,
                queue_size=execution_engine.queue.qsize(),
                worker_count=len(execution_engine.workers),
                max_workers=execution_engine.max_workers,
            ),
        )

    def get_recent_activity(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        activity_type: str | None = None,
        status: str | None = None,
        created_after: datetime | None = None,
        created_before: datetime | None = None,
        search: str | None = None,
    ) -> list[RecentActivityItem]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Recent activity limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Recent activity offset must be between 0 and 10000")
        if activity_type not in {None, "task", "orchestration_run"}:
            raise ValueError("Unsupported recent activity type")
        allowed_statuses = {
            "pending", "queued", "ready", "running",
            "completed", "failed", "cancelled",
        }
        if status is not None and status not in allowed_statuses:
            raise ValueError("Unsupported recent activity status")
        for name, value in (
            ("created_after", created_after),
            ("created_before", created_before),
        ):
            if value is not None and (
                value.tzinfo is None or value.utcoffset() is None
            ):
                raise ValueError(f"{name} must include a timezone")
        after_value = (
            created_after.astimezone(timezone.utc).isoformat()
            if created_after is not None
            else None
        )
        before_value = (
            created_before.astimezone(timezone.utc).isoformat()
            if created_before is not None
            else None
        )
        if (
            after_value is not None
            and before_value is not None
            and after_value > before_value
        ):
            raise ValueError("created_after must not be later than created_before")
        if search is not None:
            search = search.strip()
            if len(search) > 100:
                raise ValueError("Recent activity search must not exceed 100 characters")
        search_pattern = None
        if search:
            escaped_search = (
                search.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            search_pattern = f"%{escaped_search}%"

        with database.connect() as conn:
            # SQLite's built-in LOWER() only handles ASCII. CASEFOLD keeps
            # dashboard search consistent for Unicode labels and resource IDs.
            conn.create_function(
                "CASEFOLD",
                1,
                lambda value: value.casefold() if isinstance(value, str) else value,
                deterministic=True,
            )
            rows = conn.execute(
                """
                SELECT activity_type, activity_id, label, status, created_at
                FROM (
                    SELECT
                        'task' AS activity_type,
                        id AS activity_id,
                        title AS label,
                        status,
                        created_at
                    FROM tasks
                    UNION ALL
                    SELECT
                        'orchestration_run' AS activity_type,
                        run_id AS activity_id,
                        'Orchestration run' AS label,
                        status,
                        created_at
                    FROM orchestration_session_runs
                )
                WHERE (? IS NULL OR activity_type = ?)
                  AND (? IS NULL OR status = ?)
                  AND (? IS NULL OR created_at >= ?)
                  AND (? IS NULL OR created_at <= ?)
                  AND (
                    ? IS NULL
                    OR CASEFOLD(label) LIKE CASEFOLD(?) ESCAPE '\\'
                    OR CASEFOLD(activity_id) LIKE CASEFOLD(?) ESCAPE '\\'
                  )
                ORDER BY created_at DESC, activity_id DESC
                LIMIT ? OFFSET ?
                """,
                (
                    activity_type,
                    activity_type,
                    status,
                    status,
                    after_value,
                    after_value,
                    before_value,
                    before_value,
                    search_pattern,
                    search_pattern,
                    search_pattern,
                    limit,
                    offset,
                ),
            ).fetchall()

        return [
            RecentActivityItem(
                activity_type=row["activity_type"],
                activity_id=row["activity_id"],
                label=row["label"],
                status=row["status"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )
            for row in rows
        ]


dashboard_summary_service = DashboardSummaryService()
