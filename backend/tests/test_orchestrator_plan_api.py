import pytest

from app.api.orchestrator import validate_plan
from app.models.plan import ExecutionPlan


@pytest.mark.anyio
async def test_plan_validation_endpoint_returns_order_without_execution():
    plan = ExecutionPlan.model_validate({
        "goal": "Audit the approved test environment",
        "authorized_scope": "Approved staging host and web application",
        "steps": [
            {
                "id": "inventory",
                "title": "Inventory approved assets",
                "action": "asset_inventory",
            },
            {
                "id": "web_audit",
                "title": "Review web configuration",
                "action": "web_application_audit",
                "depends_on": ["inventory"],
            },
        ],
    })

    result = await validate_plan(plan)

    assert result.valid is True
    assert result.execution_order == ["inventory", "web_audit"]
    assert result.requires_human_approval is True
    assert result.executable is False
