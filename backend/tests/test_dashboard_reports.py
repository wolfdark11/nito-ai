from datetime import datetime, timezone

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.agents.registry import Agent, registry
from app.api import dashboard as dashboard_api
from app.core.database import database
from app.models.dashboard import DashboardReportItem
from app.models.task import TaskCreate
from app.services.dashboard_summary import DashboardSummaryService
from app.services.task_manager import TaskManager


REPORT_AGENT_ID = "nito-report-generation-001"


def test_dashboard_reports_are_bounded_filtered_and_redacted(tmp_path, monkeypatch):
    db_path = tmp_path / "dashboard-reports.sqlite3"
    monkeypatch.setattr(database, "db_path", db_path)
    monkeypatch.setattr(registry, "db_path", db_path)

    with registry._connect() as conn:
        conn.execute("""
            CREATE TABLE agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                capabilities TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL CHECK(status IN ('idle', 'running', 'disabled')),
                created_at TEXT NOT NULL
            )
        """)
    database.initialize()
    registry.register(Agent(
        id=REPORT_AGENT_ID,
        name="NITO Report Generation",
        capabilities=["report_generation"],
    ))
    registry.register(Agent(id="other-agent", name="Other Agent"))

    tasks = TaskManager()
    report_task = tasks.create_task(TaskCreate(
        title="Completed security report",
        agent_id=REPORT_AGENT_ID,
        input={"private_input": "must-not-be-returned"},
    ))
    tasks.update_status(report_task.id, "queued")
    tasks.update_status(report_task.id, "running")
    tasks.update_status(
        report_task.id,
        "completed",
        result={
            "success": True,
            "summary": "Generated report with api_key=summary-secret",
            "output": {
                "report_type": "security_assessment",
                "target": "example.com",
                "finding_count": 1,
                "severity_counts": {
                    "critical": 0,
                    "high": 1,
                    "medium": 0,
                    "low": 0,
                    "info": 0,
                    "unexpected": 999,
                },
                "report_markdown": (
                    "# Security Report\\nAPI key: report-secret\\n"
                    'password="private-password"\\n'
                    "Finding: Missing MFA"
                ),
                "ai_synthesis_status": "not_requested",
            },
        },
    )

    other_task = tasks.create_task(TaskCreate(
        title="Non-report task",
        agent_id="other-agent",
    ))
    tasks.update_status(other_task.id, "queued")
    tasks.update_status(other_task.id, "running")
    tasks.update_status(
        other_task.id,
        "completed",
        result={
            "success": True,
            "output": {"report_type": "security_assessment"},
        },
    )

    reports = DashboardSummaryService().get_reports(limit=10)

    assert len(reports) == 1
    report = reports[0]
    assert report.task_id == report_task.id
    assert report.target == "example.com"
    assert report.finding_count == 1
    assert report.severity_counts == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert "[REDACTED]" in report.report_markdown
    assert "report-secret" not in report.report_markdown
    assert "private-password" not in report.report_markdown
    assert "summary-secret" not in report.summary
    assert "must-not-be-returned" not in report.model_dump_json()
    assert "unexpected" not in report.severity_counts
    assert report.truncated is False


def test_dashboard_reports_reject_invalid_bounds(tmp_path, monkeypatch):
    db_path = tmp_path / "dashboard-reports-bounds.sqlite3"
    monkeypatch.setattr(database, "db_path", db_path)
    database.initialize()

    with pytest.raises(ValueError, match="limit must be between 1 and 100"):
        DashboardSummaryService().get_reports(limit=0)
    with pytest.raises(ValueError, match="offset must be between 0 and 10000"):
        DashboardSummaryService().get_reports(offset=10001)


class FakeReportService:
    def __init__(self, reports=None, error=None):
        self.reports = reports or []
        self.error = error

    def get_reports(self, *, limit=20, offset=0):
        if self.error:
            raise self.error
        return self.reports[offset:offset + limit]


def test_dashboard_reports_endpoint_returns_report_items(monkeypatch):
    item = DashboardReportItem(
        task_id="report-task",
        title="Security report",
        created_at=datetime(2026, 12, 24, tzinfo=timezone.utc),
        summary="Report generated",
        target="example.com",
        finding_count=0,
        severity_counts={
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        },
        report_markdown="# Security Report",
        ai_synthesis_status="not_requested",
    )
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeReportService([item]),
    )

    result = dashboard_api.get_dashboard_reports(
        limit=10,
        offset=0,
        principal="operator",
    )

    assert result == [item]


def test_dashboard_reports_endpoint_hides_storage_errors(monkeypatch):
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeReportService(error=RuntimeError("database password=secret")),
    )

    with pytest.raises(HTTPException) as exc:
        dashboard_api.get_dashboard_reports(
            limit=10,
            offset=0,
            principal="operator",
        )

    assert exc.value.status_code == 500
    assert exc.value.detail == "Dashboard reports could not be retrieved"
    assert "secret" not in exc.value.detail



def test_dashboard_report_schema_rejects_unbounded_content_and_negative_counts():
    payload = {
        "task_id": "report-task",
        "title": "Security report",
        "created_at": datetime(2026, 12, 24, tzinfo=timezone.utc),
        "summary": "Report generated",
        "target": "example.com",
        "finding_count": 0,
        "severity_counts": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        },
        "report_markdown": "# Security Report",
        "ai_synthesis_status": "not_requested",
    }

    with pytest.raises(ValidationError):
        DashboardReportItem(**{**payload, "report_markdown": "x" * 40001})
    with pytest.raises(ValidationError):
        DashboardReportItem(**{**payload, "finding_count": -1})
