import json
from datetime import datetime, timezone

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.models.task import Task, TaskCreate


class PlanTaskMaterializer:
    """Create durable pending tasks for an approved orchestration run.

    Materialization never queues tasks or invokes the Execution Engine.
    """

    def materialize(self, run_id: str) -> list[Task]:
        now = datetime.now(timezone.utc)
        created_tasks: list[Task] = []

        with database.connect() as conn:
            # Serialize concurrent materializers before checking existing mappings.
            conn.execute("BEGIN IMMEDIATE")
            run = conn.execute(
                """
                SELECT
                    r.run_id,
                    r.status,
                    s.plan_id,
                    p.plan_json,
                    a.plan_id AS approved_plan_id
                FROM orchestration_session_runs AS r
                JOIN orchestration_sessions AS s ON s.session_id = r.session_id
                JOIN orchestration_plans AS p ON p.plan_id = s.plan_id
                LEFT JOIN plan_approvals AS a ON a.plan_id = p.plan_id
                WHERE r.run_id = ?
                """,
                (run_id,),
            ).fetchone()

            if run is None:
                raise LookupError("Orchestration run not found")
            if run["approved_plan_id"] is None:
                raise PermissionError("An approved plan is required")
            if run["status"] != "ready":
                raise ValueError("Only a ready orchestration run can be materialized")

            existing = conn.execute(
                """
                SELECT COUNT(*) AS count
                FROM orchestration_step_tasks
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()["count"]
            if existing:
                raise ValueError("Tasks have already been materialized for this run")

            plan = ExecutionPlan.model_validate_json(run["plan_json"])
            plan_steps = {step.id: step for step in plan.steps}
            run_steps = conn.execute(
                """
                SELECT step_id, position
                FROM orchestration_session_run_steps
                WHERE run_id = ?
                ORDER BY position
                """,
                (run_id,),
            ).fetchall()

            if len(run_steps) != len(plan_steps):
                raise RuntimeError("Run step snapshot does not match its source plan")

            for row in run_steps:
                step = plan_steps.get(row["step_id"])
                if step is None:
                    raise RuntimeError("Run contains a step missing from its source plan")

                task_data = TaskCreate(
                    title=step.title,
                    description=step.description,
                    agent_id=step.agent_id,
                    input={
                        "action": step.action,
                        "authorized_scope": plan.authorized_scope,
                        "plan_id": plan.plan_id,
                        "run_id": run_id,
                        "step_id": step.id,
                        "depends_on": step.depends_on,
                        "required_capabilities": step.required_capabilities,
                        "parameters": step.input,
                    },
                )
                task = Task(**task_data.model_dump(), created_at=now)
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, title, description, agent_id, status,
                        input, result, error, created_at, started_at, completed_at
                    )
                    VALUES (?, ?, ?, ?, 'pending', ?, NULL, NULL, ?, NULL, NULL)
                    """,
                    (
                        task.id,
                        task.title,
                        task.description,
                        task.agent_id,
                        json.dumps(task.input),
                        now.isoformat(),
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO orchestration_step_tasks (run_id, step_id, task_id)
                    VALUES (?, ?, ?)
                    """,
                    (run_id, step.id, task.id),
                )
                created_tasks.append(task)

        return created_tasks

    def get_task_id(self, run_id: str, step_id: str) -> str | None:
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT task_id
                FROM orchestration_step_tasks
                WHERE run_id = ? AND step_id = ?
                """,
                (run_id, step_id),
            ).fetchone()
        return row["task_id"] if row is not None else None


plan_task_materializer = PlanTaskMaterializer()
