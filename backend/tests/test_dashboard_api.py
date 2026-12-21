from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api import dashboard as dashboard_api
from app.models.dashboard import (
    AgentPerformanceItem,
    DashboardSummary,
    ExecutionEngineRuntime,
    RecentActivityItem,
)


class FakeDashboardService:
    def __init__(self, summary=None, error=None, activity=None):
        self.summary = summary
        self.error = error
        self.activity = activity or []

    def get_summary(self):
        if self.error:
            raise self.error
        return self.summary

    def get_recent_activity(
        self,
        *,
        limit=20,
        offset=0,
        activity_type=None,
        status=None,
        created_after=None,
        created_before=None,
        search=None,
    ):
        if self.error:
            raise self.error
        activity = [
            item for item in self.activity
            if activity_type is None or item.activity_type == activity_type
        ]
        if status is not None:
            activity = [item for item in activity if item.status == status]
        if created_after is not None:
            activity = [item for item in activity if item.created_at >= created_after]
        if created_before is not None:
            activity = [item for item in activity if item.created_at <= created_before]
        if search:
            term = search.casefold()
            activity = [
                item for item in activity
                if term in item.label.casefold() or term in item.activity_id.casefold()
            ]
        return activity[offset:offset + limit]

    def get_agent_performance(self, *, limit=50, offset=0):
        if self.error:
            raise self.error
        return self.activity[:limit]


def make_summary():
    return DashboardSummary(
        generated_at=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc),
        agents={"total": 1, "idle": 1},
        tasks={"total": 2, "pending": 1, "queued": 1},
        plans={"total": 1, "pending_approval": 1},
        runs={"total": 0},
        executions={"total": 0},
        execution_engine=ExecutionEngineRuntime(
            is_running=True,
            queue_size=3,
            worker_count=2,
            max_workers=2,
        ),
    )


def test_dashboard_summary_endpoint_returns_aggregated_counts(monkeypatch):
    summary = make_summary()
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeDashboardService(summary),
    )

    result = dashboard_api.get_dashboard_summary()

    assert result == summary
    assert result.tasks["queued"] == 1


def test_dashboard_summary_endpoint_hides_storage_errors(monkeypatch):
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeDashboardService(error=RuntimeError("database password=secret")),
    )

    with pytest.raises(HTTPException) as exc:
        dashboard_api.get_dashboard_summary()

    assert exc.value.status_code == 500
    assert exc.value.detail == "Dashboard summary could not be retrieved"
    assert "secret" not in exc.value.detail



def test_dashboard_recent_activity_endpoint_returns_bounded_events(monkeypatch):
    activity = [
        RecentActivityItem(
            activity_type="task",
            activity_id="task-1",
            label="Inventory task",
            status="completed",
            created_at=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc),
        )
    ]
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeDashboardService(activity=activity),
    )

    result = dashboard_api.get_recent_activity(
        limit=10,
        offset=0,
        activity_type="task",
        status="completed",
        created_after=datetime(2026, 12, 21, 11, 0, tzinfo=timezone.utc),
        created_before=datetime(2026, 12, 21, 13, 0, tzinfo=timezone.utc),
        search="Inventory",
    )

    assert result == activity



def test_dashboard_agent_performance_endpoint_returns_aggregates(monkeypatch):
    item = AgentPerformanceItem(
        agent_id="agent-1",
        name="Agent One",
        status="idle",
        total_executions=4,
        completed=3,
        failed=1,
        cancelled=0,
        success_rate=0.75,
        average_duration_seconds=12.5,
    )
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeDashboardService(activity=[item]),
    )

    result = dashboard_api.get_agent_performance(limit=10, offset=20)

    assert result == [item]


def test_dashboard_recent_activity_returns_422_for_invalid_time_filter(monkeypatch):
    monkeypatch.setattr(
        dashboard_api,
        "dashboard_summary_service",
        FakeDashboardService(
            error=ValueError("created_after must include a timezone")
        ),
    )

    with pytest.raises(HTTPException) as exc:
        dashboard_api.get_recent_activity()

    assert exc.value.status_code == 422
    assert exc.value.detail == "created_after must include a timezone"
