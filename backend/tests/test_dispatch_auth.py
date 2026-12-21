from app.core.approval_auth import require_approval_principal
from app.api.orchestrator import router as orchestrator_router
from app.api.tasks import router as tasks_router


def test_all_task_dispatch_routes_require_operator_authentication():
    expected_orchestrator_paths = {
        "/dispatch",
        "/runs/{run_id}/advance",
    }

    secured_orchestrator_paths = {
        route.path
        for route in orchestrator_router.routes
        if any(
            dependency.call is require_approval_principal
            for dependency in route.dependant.dependencies
        )
    }
    secured_task_paths = {
        route.path
        for route in tasks_router.routes
        if any(
            dependency.call is require_approval_principal
            for dependency in route.dependant.dependencies
        )
    }

    assert expected_orchestrator_paths <= secured_orchestrator_paths
    assert "/{task_id}/queue" in secured_task_paths
