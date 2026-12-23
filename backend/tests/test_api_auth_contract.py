from app.core.approval_auth import require_approval_principal
from app.api.ai import router as ai_router
from app.api.agents import router as agents_router
from app.api.dashboard import router as dashboard_router
from app.api.orchestrator import router as orchestrator_router
from app.api.tasks import router as tasks_router


def _requires_operator_authentication(route):
    return any(
        dependency.call is require_approval_principal
        for dependency in route.dependant.dependencies
    )


def test_all_agent_endpoints_require_operator_authentication():
    assert agents_router.routes
    assert all(_requires_operator_authentication(route) for route in agents_router.routes)


def test_all_task_endpoints_require_operator_authentication():
    assert tasks_router.routes
    assert all(_requires_operator_authentication(route) for route in tasks_router.routes)


def test_orchestration_state_and_data_endpoints_require_operator_authentication():
    unprotected_routes = {
        route.path
        for route in orchestrator_router.routes
        if not _requires_operator_authentication(route)
    }

    assert unprotected_routes == {"/orchestrator/plans/validate"}



def test_all_dashboard_endpoints_require_operator_authentication():
    assert dashboard_router.routes
    assert all(
        _requires_operator_authentication(route)
        for route in dashboard_router.routes
    )


def test_all_ai_endpoints_require_operator_authentication():
    assert ai_router.routes
    assert all(
        _requires_operator_authentication(route)
        for route in ai_router.routes
    )
