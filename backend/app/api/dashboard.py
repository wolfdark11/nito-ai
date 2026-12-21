from fastapi import APIRouter, Depends, HTTPException

from app.core.approval_auth import require_approval_principal
from app.models.dashboard import DashboardSummary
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
