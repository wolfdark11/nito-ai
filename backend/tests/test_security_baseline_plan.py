from app.models.plan import ExecutionPlan, PlanStep
from app.services.plan_validator import validate_execution_plan


def test_security_baseline_plan_validates_with_capability_routed_steps():
    plan = ExecutionPlan(
        goal="Collect a scoped passive inventory and review HTTPS security headers",
        authorized_scope="example.com",
        steps=[
            PlanStep(
                id="asset-inventory",
                title="Collect passive DNS inventory",
                action="asset_inventory",
                required_capabilities=["asset_inventory"],
                input={"target": "example.com"},
            ),
            PlanStep(
                id="web-headers",
                title="Review HTTPS security headers",
                action="web_application_audit",
                required_capabilities=["web_security_headers"],
                depends_on=["asset-inventory"],
                input={"target": "example.com"},
            ),
        ],
    )

    result = validate_execution_plan(plan)

    assert result.valid is True
    assert result.execution_order == ["asset-inventory", "web-headers"]
    assert result.step_count == 2
    assert result.requires_human_approval is True
    assert result.executable is False
