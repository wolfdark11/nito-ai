from app.core.approval_auth import require_approval_principal
from app.api.ai import router as ai_router
from app.api.agents import router as agents_router
from app.api.dashboard import router as dashboard_router
from app.api.investigations import router as investigations_router
from app.api.kali_integration import router as kali_integration_router
from app.api.orchestrator import router as orchestrator_router
from app.api.tasks import router as tasks_router


def _iter_routes(router):
    for route in router.routes:
        original_router = getattr(route, "original_router", None)
        if original_router is not None:
            yield from _iter_routes(original_router)
        else:
            yield route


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


def test_all_investigation_research_and_browser_endpoints_require_operator_authentication():
    routes = list(_iter_routes(investigations_router))
    assert len(routes) >= 15
    assert all(_requires_operator_authentication(route) for route in routes)


def test_all_kali_integration_endpoints_require_operator_authentication():
    assert kali_integration_router.routes
    assert all(
        _requires_operator_authentication(route)
        for route in kali_integration_router.routes
    )
