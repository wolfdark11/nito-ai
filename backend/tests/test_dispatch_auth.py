from app.core.approval_auth import require_approval_principal
from app.api.orchestrator import router as orchestrator_router
from app.api.tasks import router as tasks_router


def test_all_task_dispatch_routes_require_operator_authentication():
    expected_paths = {
        "/orchestrator/dispatch",
        "/orchestrator/runs/{run_id}/advance",
        "/tasks/{task_id}/queue",
    }

    secured_paths = {
        route.path
        for router in (orchestrator_router, tasks_router)
        for route in router.routes
        if any(
            dependency.call is require_approval_principal
            for dependency in route.dependant.dependencies
        )
    }

    assert expected_paths <= secured_paths
