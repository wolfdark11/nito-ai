from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.approval_auth import require_approval_principal
from app.models.dashboard import (
    AgentPerformanceItem,
    DashboardSummary,
    DashboardPlanItem,
    DashboardReportItem,
    DashboardTaskItem,
    DashboardRunItem,
    RecentActivityItem,
)
from app.services.dashboard_summary import dashboard_summary_service


router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def get_dashboard_summary(
    principal: str = Depends(require_approval_principal),
):
    """Return non-sensitive operational counts to an authenticated operator."""
    try:
        return dashboard_summary_service.get_summary()
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Dashboard summary could not be retrieved",
        ) from exc


@router.get("/runs", response_model=list[DashboardRunItem])
def get_dashboard_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """Return bounded run progress without step error details."""
    try:
        return dashboard_summary_service.get_runs(
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Dashboard runs could not be retrieved",
        ) from exc


@router.get("/plans", response_model=list[DashboardPlanItem])
def get_dashboard_plans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """Return plan metadata and dependency structure without step input payloads."""
    try:
        return dashboard_summary_service.get_plans(
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Dashboard plans could not be retrieved",
        ) from exc


@router.get("/reports", response_model=list[DashboardReportItem])
def get_dashboard_reports(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """Return bounded, redacted security reports without raw task payloads."""
    try:
        return dashboard_summary_service.get_reports(
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Dashboard reports could not be retrieved",
        ) from exc


@router.get("/tasks", response_model=list[DashboardTaskItem])
def get_dashboard_tasks(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    status: Literal[
        "pending", "queued", "running", "completed", "failed", "cancelled"
    ] | None = Query(default=None),
    principal: str = Depends(require_approval_principal),
):
    """Return bounded task metadata without inputs, results, or error details."""
    try:
        return dashboard_summary_service.get_tasks(
            limit=limit,
            offset=offset,
            status=status,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Dashboard tasks could not be retrieved",
        ) from exc


@router.get("/recent-activity", response_model=list[RecentActivityItem])
def get_recent_activity(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    activity_type: Literal["task", "orchestration_run"] | None = Query(default=None),
    status: Literal[
        "pending", "queued", "ready", "running",
        "completed", "failed", "cancelled",
    ] | None = Query(default=None),
    created_after: datetime | None = Query(default=None),
    created_before: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    principal: str = Depends(require_approval_principal),
):
    """Return recent task and orchestration-run events for the dashboard."""
    try:
        return dashboard_summary_service.get_recent_activity(
            limit=limit,
            offset=offset,
            activity_type=activity_type,
            status=status,
            created_after=created_after,
            created_before=created_before,
            search=search,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Recent activity could not be retrieved",
        ) from exc


@router.get("/agent-performance", response_model=list[AgentPerformanceItem])
def get_agent_performance(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: str = Depends(require_approval_principal),
):
    """Return bounded aggregate execution performance by agent."""
    try:
        return dashboard_summary_service.get_agent_performance(
            limit=limit,
            offset=offset,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Agent performance metrics could not be retrieved",
        ) from exc
