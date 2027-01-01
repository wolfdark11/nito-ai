"""Bridge a completed Web Application Audit task into Investigation Memory.

The bridge imports only bounded, allowlisted, redacted response-header
metadata from a completed task that belongs to the same approved plan,
session, run, and step. It never performs network access and never copies
raw cookies, credentials, or response bodies.
"""

from typing import Any

from app.agents.web_application_audit import AGENT_ID as WEB_AUDIT_AGENT_ID
from app.core.scope import configured_scope_domains, normalize_domain
from app.models.investigation import Observation, ObservationCreate
from app.models.investigation_setup import WebAuditImportResult
from app.services.investigation_memory import (
    InvestigationMemory,
    ScopeViolationError,
    investigation_memory,
)
from app.services.orchestration_scheduler import orchestration_scheduler
from app.services.passive_capture import build_header_snapshot, scan_page_content
from app.services.plan_session_store import plan_session_store
from app.services.plan_task_materializer import plan_task_materializer
from app.services.task_manager import task_manager


class WebAuditMemoryBridge:
    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def _require_task_ownership(
        self, session_id: str, session_plan_id: str, task: Any
    ) -> None:
        task_input = task.input if isinstance(task.input, dict) else {}
        run_id = task_input.get("run_id")
        plan_id = task_input.get("plan_id")
        step_id = task_input.get("step_id")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("Task is not linked to an orchestration run")
        if not isinstance(plan_id, str) or plan_id != session_plan_id:
            raise ValueError("Task does not belong to this investigation session")
        run = orchestration_scheduler.get_run(run_id)
        if run is None or run.session_id != session_id:
            raise ValueError("Task does not belong to this investigation session")
        if (
            not isinstance(step_id, str)
            or plan_task_materializer.get_task_id(run_id, step_id) != task.id
        ):
            raise ValueError(
                "Task is not linked to an orchestration step of this session"
            )

    def import_completed_task(
        self,
        session_id: str,
        task_id: str,
        *,
        recorded_by: str,
    ) -> WebAuditImportResult:
        session = plan_session_store.get(session_id)
        if session is None:
            raise LookupError("Investigation session not found")

        task = task_manager.get_task(task_id)
        if task is None:
            raise LookupError("Task not found")
        if task.agent_id != WEB_AUDIT_AGENT_ID:
            raise ValueError("Task is not a web application audit task")
        if task.status != "completed":
            raise ValueError("Web application audit task is not completed")

        self._require_task_ownership(session_id, session.plan_id, task)

        result = task.result if isinstance(task.result, dict) else None
        output = result.get("output") if result else None
        if not isinstance(output, dict):
            raise ValueError("Web application audit task has no structured output")
        try:
            target = normalize_domain(str(output.get("target") or ""))
        except ValueError as exc:
            raise ValueError("Web application audit task has an invalid target") from exc

        try:
            allowed = configured_scope_domains()
        except ValueError as exc:
            raise ScopeViolationError(
                "Authorized security scope is not configured; observation was not imported"
            ) from exc
        if target not in allowed:
            raise ScopeViolationError(
                "Web application audit target is outside the authorized security scope"
            )

        raw_headers = (
            output.get("headers") if isinstance(output.get("headers"), dict) else {}
        )
        header_snapshot = build_header_snapshot(raw_headers)
        content_findings = scan_page_content("", raw_headers)
        final_host = output.get("final_host")
        status_code = output.get("status_code")

        page_data: dict[str, Any] = {
            "url": f"https://{target}/",
            "title": str(final_host or target)[:200],
            "headings": [],
            "form_count": 0,
            "links": [],
            "response_headers": header_snapshot,
            "request_origin": None,
            "tls": None,
            "content_findings": content_findings,
            "capture_version": 1,
            "source": "web_application_audit",
            "source_task_id": task_id,
        }
        if isinstance(final_host, str) and final_host.strip():
            page_data["final_host"] = final_host.strip()[:253]
        if isinstance(status_code, int) and not isinstance(status_code, bool):
            page_data["status_code"] = status_code

        observation: Observation = self._memory.add_observation(
            session_id,
            ObservationCreate(
                kind="page",
                target=target,
                summary=(
                    f"Observed HTTPS response metadata for {target} "
                    f"from web application audit task {task_id}"
                )[:500],
                data=page_data,
            ),
            recorded_by=recorded_by,
        )
        return WebAuditImportResult(
            session_id=session_id,
            task_id=task_id,
            target=target,
            created_observation_ids=[observation.observation_id],
        )


web_audit_memory_bridge = WebAuditMemoryBridge()
