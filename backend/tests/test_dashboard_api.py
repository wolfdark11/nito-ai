from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api import dashboard as dashboard_api
from app.models.dashboard import DashboardSummary, ExecutionEngineRuntime


class FakeDashboardService:
    def __init__(self, summary=None, error=None):
        self.summary = summary
        self.error = error

    def get_summary(self):
        if self.error:
            raise self.error
        return self.summary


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
