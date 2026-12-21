from datetime import datetime, timezone

from app.core.database import database
from app.core.execution_engine import execution_engine
from app.models.dashboard import DashboardSummary, ExecutionEngineRuntime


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


dashboard_summary_service = DashboardSummaryService()
