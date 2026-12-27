import pytest
from pydantic import ValidationError

from app.models.plan import ExecutionPlan
from app.services.plan_validator import validate_execution_plan


def make_plan(steps, **overrides):
    data = {
        "goal": "Review the authorized staging environment",
        "authorized_scope": "Company-owned staging assets only",
        "steps": steps,
    }
    data.update(overrides)
    return ExecutionPlan.model_validate(data)


def test_plan_validator_returns_deterministic_topological_order():
    plan = make_plan([
        {"id": "inventory", "title": "Inventory assets", "action": "asset_inventory"},
        {
            "id": "web_audit",
            "title": "Audit web configuration",
            "action": "web_application_audit",
            "depends_on": ["inventory"],
        },
        {
            "id": "report",
            "title": "Prepare audit report",
            "action": "report_generation",
            "depends_on": ["web_audit", "inventory"],
        },
    ])

    result = validate_execution_plan(plan)

    assert result.execution_order == ["inventory", "web_audit", "report"]
    assert result.step_count == 3
    assert result.requires_human_approval is True
    assert result.executable is False


def test_plan_validator_handles_independent_steps_in_input_order():
    plan = make_plan([
        {"id": "network", "title": "Inventory authorized assets", "action": "asset_inventory"},
        {"id": "config", "title": "Review configuration", "action": "configuration_audit"},
    ])

    result = validate_execution_plan(plan)

    assert result.execution_order == ["network", "config"]


@pytest.mark.parametrize("steps, message", [
    (
        [
            {"id": "audit", "title": "Audit one", "action": "configuration_audit"},
            {"id": "audit", "title": "Audit two", "action": "configuration_audit"},
        ],
        "step IDs must be unique",
    ),
    (
        [
            {
                "id": "audit",
                "title": "Audit one",
                "action": "configuration_audit",
                "depends_on": ["missing"],
            },
        ],
        "unknown dependencies",
    ),
    (
        [
            {
                "id": "alpha",
                "title": "Audit alpha",
                "action": "configuration_audit",
                "depends_on": ["beta"],
            },
            {
                "id": "beta",
                "title": "Audit beta",
                "action": "configuration_audit",
                "depends_on": ["alpha"],
            },
        ],
        "contains a cycle",
    ),
    (
        [
            {
                "id": "audit",
                "title": "Audit one",
                "action": "configuration_audit",
                "depends_on": ["audit"],
            },
        ],
        "cannot depend on itself",
    ),
])
def test_plan_rejects_invalid_dependency_graphs(steps, message):
    with pytest.raises(ValidationError, match=message):
        make_plan(steps)


def test_plan_rejects_unsupported_action_type():
    with pytest.raises(ValidationError):
        make_plan([{
            "id": "step",
            "title": "Unsupported action",
            "action": "arbitrary_shell_command",
        }])


def test_plan_requires_authorized_scope_and_limits_step_count():
    with pytest.raises(ValidationError):
        make_plan([{
            "id": "step",
            "title": "Inventory assets",
            "action": "asset_inventory",
        }], authorized_scope="")

    steps = [
        {"id": f"step-{index}", "title": f"Inventory {index}", "action": "asset_inventory"}
        for index in range(13)
    ]
    with pytest.raises(ValidationError):
        make_plan(steps)


def test_plan_accepts_specific_web_security_headers_action():
    plan = make_plan([{
        "id": "headers",
        "title": "Review HTTPS security headers",
        "action": "web_security_headers",
    }])

    assert validate_execution_plan(plan).execution_order == ["headers"]



def test_plan_rejects_caller_supplied_dependency_results():
    with pytest.raises(ValidationError, match="reserved for trusted orchestration"):
        make_plan([
            {
                "id": "report",
                "title": "Generate assessment report",
                "action": "report_generation",
                "input": {
                    "target": "example.test",
                    "findings": [],
                    "dependency_results": {},
                },
            }
        ])
