from datetime import datetime, timezone

from app.core.database import database
from app.core.execution_engine import execution_engine
from app.models.dashboard import (
    AgentPerformanceItem,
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

    def get_agent_performance(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AgentPerformanceItem]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Agent performance limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Agent performance offset must be between 0 and 10000")

        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    a.id AS agent_id,
                    a.name,
                    a.status,
                    COUNT(e.id) AS total_executions,
                    SUM(CASE WHEN e.status = 'completed' THEN 1 ELSE 0 END) AS completed,
                    SUM(CASE WHEN e.status = 'failed' THEN 1 ELSE 0 END) AS failed,
                    SUM(CASE WHEN e.status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled,
                    AVG(
                        CASE
                            WHEN e.completed_at IS NOT NULL
                            THEN (julianday(e.completed_at) - julianday(e.started_at)) * 86400
                            ELSE NULL
                        END
                    ) AS average_duration_seconds
                FROM agents AS a
                LEFT JOIN execution_history AS e ON e.agent_id = a.id
                GROUP BY a.id, a.name, a.status
                ORDER BY total_executions DESC, a.id ASC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

        items = []
        for row in rows:
            total = row["total_executions"]
            completed = row["completed"] or 0
            items.append(
                AgentPerformanceItem(
                    agent_id=row["agent_id"],
                    name=row["name"],
                    status=row["status"],
                    total_executions=total,
                    completed=completed,
                    failed=row["failed"] or 0,
                    cancelled=row["cancelled"] or 0,
                    success_rate=(completed / total) if total else 0.0,
                    average_duration_seconds=row["average_duration_seconds"],
                )
            )
        return items

    def get_recent_activity(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> list[RecentActivityItem]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Recent activity limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Recent activity offset must be between 0 and 10000")

        with database.connect() as conn:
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
                ORDER BY created_at DESC, activity_id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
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
