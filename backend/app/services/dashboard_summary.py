import json
from datetime import datetime, timezone

from app.ai.privacy import redact_sensitive_text
from app.core.database import database
from app.core.execution_engine import execution_engine
from app.services.plan_store import plan_store

from app.models.dashboard import (
    AgentPerformanceItem,
    DashboardTaskItem,
    DashboardSummary,
    DashboardPlanItem,
    DashboardReportItem,
    DashboardPlanStep,
    DashboardRunItem,
    DashboardRunStep,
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
                WITH plan_statuses AS (
                    SELECT
                        CASE
                            WHEN a.plan_id IS NULL THEN 'pending_approval'
                            ELSE 'approved'
                        END AS status
                    FROM orchestration_plans AS p
                    LEFT JOIN plan_approvals AS a ON a.plan_id = p.plan_id
                )
                SELECT status, COUNT(*) AS count
                FROM plan_statuses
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

    def get_runs(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> list[DashboardRunItem]:
        """Return bounded orchestration progress without step error details."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Dashboard run limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Dashboard run offset must be between 0 and 10000")

        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    r.run_id, r.session_id, r.status, r.created_at, r.updated_at,
                    s.step_id, s.position, s.depends_on_json, s.status AS step_status,
                    m.task_id
                FROM orchestration_session_runs AS r
                LEFT JOIN orchestration_session_run_steps AS s
                    ON s.run_id = r.run_id
                LEFT JOIN orchestration_step_tasks AS m
                    ON m.run_id = s.run_id AND m.step_id = s.step_id
                WHERE r.run_id IN (
                    SELECT run_id
                    FROM orchestration_session_runs
                    ORDER BY created_at DESC, run_id DESC
                    LIMIT ? OFFSET ?
                )
                ORDER BY r.created_at DESC, r.run_id DESC, s.position
                """,
                (limit, offset),
            ).fetchall()

        grouped = {}
        for row in rows:
            run_id = row["run_id"]
            if run_id not in grouped:
                grouped[run_id] = {
                    "run_id": run_id,
                    "session_id": row["session_id"],
                    "status": row["status"],
                    "created_at": datetime.fromisoformat(row["created_at"]),
                    "updated_at": datetime.fromisoformat(row["updated_at"]),
                    "steps": [],
                }

            if row["step_id"] is not None:
                grouped[run_id]["steps"].append(
                    DashboardRunStep(
                        step_id=row["step_id"],
                        position=row["position"],
                        task_id=row["task_id"],
                        depends_on=json.loads(row["depends_on_json"]),
                        status=row["step_status"],
                    )
                )

        return [
            DashboardRunItem(
                **run,
                ready_step_ids=[
                    step.step_id for step in run["steps"] if step.status == "ready"
                ],
            )
            for run in grouped.values()
        ]

    def get_plans(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[DashboardPlanItem]:
        """Return plan structure and latest session reference without task inputs."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Dashboard plan limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Dashboard plan offset must be between 0 and 10000")

        stored_plans = plan_store.list(limit=limit, offset=offset)
        latest_sessions = {}
        with database.connect() as conn:
            for stored in stored_plans:
                row = conn.execute(
                    """
                    SELECT session_id
                    FROM orchestration_sessions
                    WHERE plan_id = ?
                    ORDER BY created_at DESC, session_id DESC
                    LIMIT 1
                    """,
                    (stored.plan.plan_id,),
                ).fetchone()
                latest_sessions[stored.plan.plan_id] = (
                    row["session_id"] if row is not None else None
                )

        return [
            DashboardPlanItem(
                plan_id=stored.plan.plan_id,
                goal=stored.plan.goal,
                authorized_scope=stored.plan.authorized_scope,
                status=stored.status,
                created_at=stored.created_at,
                steps=[
                    DashboardPlanStep(
                        id=step.id,
                        title=step.title,
                        action=step.action,
                        depends_on=step.depends_on,
                    )
                    for step in stored.plan.steps
                ],
                requires_human_approval=stored.requires_human_approval,
                latest_session_id=latest_sessions.get(stored.plan.plan_id),
                executable=False,
            )
            for stored in stored_plans
        ]

    def get_reports(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> list[DashboardReportItem]:
        """Return bounded, redacted reports from completed report-generation tasks."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Dashboard report limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Dashboard report offset must be between 0 and 10000")

        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, title, created_at, result
                FROM tasks
                WHERE agent_id = ?
                  AND status = 'completed'
                  AND result IS NOT NULL
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                ("nito-report-generation-001", limit, offset),
            ).fetchall()

        reports = []
        for row in rows:
            try:
                result = json.loads(row["result"])
                output = result.get("output") if isinstance(result, dict) else None
                if not isinstance(output, dict) or output.get("report_type") != "security_assessment":
                    continue

                raw_markdown = output.get("report_markdown")
                if not isinstance(raw_markdown, str):
                    continue
                safe_markdown = redact_sensitive_text(raw_markdown)
                truncated = len(safe_markdown) > 40000
                if truncated:
                    safe_markdown = safe_markdown[:39980] + "\\n[Report truncated by dashboard limit.]"

                raw_severities = output.get("severity_counts")
                if not isinstance(raw_severities, dict):
                    raw_severities = {}
                severity_counts = {
                    severity: (
                        raw_severities.get(severity, 0)
                        if type(raw_severities.get(severity, 0)) is int
                        and raw_severities.get(severity, 0) >= 0
                        else 0
                    )
                    for severity in ("critical", "high", "medium", "low", "info")
                }

                raw_target = output.get("target")
                raw_summary = result.get("summary")
                raw_count = output.get("finding_count")
                raw_ai_status = output.get("ai_synthesis_status")
                reports.append(
                    DashboardReportItem(
                        task_id=row["id"],
                        title=row["title"],
                        created_at=datetime.fromisoformat(row["created_at"]),
                        summary=redact_sensitive_text(raw_summary)[:2000]
                        if isinstance(raw_summary, str) else "Report generated",
                        target=redact_sensitive_text(raw_target)[:512]
                        if isinstance(raw_target, str) else "Not specified",
                        finding_count=raw_count
                        if type(raw_count) is int and raw_count >= 0 else 0,
                        severity_counts=severity_counts,
                        report_markdown=safe_markdown,
                        ai_synthesis_status=raw_ai_status
                        if isinstance(raw_ai_status, str) else "unknown",
                        truncated=truncated,
                    )
                )
            except (TypeError, ValueError, KeyError):
                continue

        return reports

    def get_tasks(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
    ) -> list[DashboardTaskItem]:
        """Return task metadata only; payloads, results and errors stay private."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Dashboard task limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Dashboard task offset must be between 0 and 10000")
        allowed_statuses = {
            "pending", "queued", "running", "completed", "failed", "cancelled"
        }
        if status is not None and status not in allowed_statuses:
            raise ValueError("Unsupported dashboard task status")

        with database.connect() as conn:
            if status is None:
                rows = conn.execute(
                    """
                    SELECT t.id, t.title, t.agent_id, t.status, t.created_at,
                           t.started_at, t.completed_at,
                           EXISTS(
                               SELECT 1 FROM orchestration_step_tasks AS m
                               WHERE m.task_id = t.id
                           ) AS orchestration_managed
                    FROM tasks AS t
                    ORDER BY t.created_at DESC, t.id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT t.id, t.title, t.agent_id, t.status, t.created_at,
                           t.started_at, t.completed_at,
                           EXISTS(
                               SELECT 1 FROM orchestration_step_tasks AS m
                               WHERE m.task_id = t.id
                           ) AS orchestration_managed
                    FROM tasks AS t
                    WHERE t.status = ?
                    ORDER BY t.created_at DESC, t.id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (status, limit, offset),
                ).fetchall()

        return [
            DashboardTaskItem(
                id=row["id"],
                title=row["title"],
                agent_id=row["agent_id"],
                status=row["status"],
                created_at=datetime.fromisoformat(row["created_at"]),
                started_at=(
                    datetime.fromisoformat(row["started_at"])
                    if row["started_at"] else None
                ),
                completed_at=(
                    datetime.fromisoformat(row["completed_at"])
                    if row["completed_at"] else None
                ),
                orchestration_managed=bool(row["orchestration_managed"]),
            )
            for row in rows
        ]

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
        search_term = search or None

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
                    OR instr(CASEFOLD(label), CASEFOLD(?)) > 0
                    OR instr(CASEFOLD(activity_id), CASEFOLD(?)) > 0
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
                    search_term,
                    search_term,
                    search_term,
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
