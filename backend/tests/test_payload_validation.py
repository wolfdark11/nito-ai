import pytest
from pydantic import ValidationError

from app.core.payload_validation import validate_json_payload
from app.models.plan import PlanStep
from app.models.task import TaskCreate


def test_payload_validator_rejects_oversized_serialized_value():
    with pytest.raises(ValueError, match="cannot exceed"):
        validate_json_payload(
            {"chunks": ["x" * 8000 for _ in range(10)]},
            label="Test payload",
        )


def test_payload_validator_rejects_excessive_nesting():
    nested = "leaf"
    for _ in range(14):
        nested = {"child": nested}

    with pytest.raises(ValueError, match="nesting depth"):
        validate_json_payload(nested, label="Test payload")


def test_payload_validator_rejects_non_finite_numbers():
    with pytest.raises(ValueError, match="non-finite"):
        validate_json_payload({"score": float("inf")}, label="Test payload")


def test_task_create_rejects_oversized_input():
    with pytest.raises(ValidationError, match="Task input cannot exceed"):
        TaskCreate(
            title="Oversized task input",
            input={"chunks": ["x" * 8000 for _ in range(10)]},
        )


def test_plan_step_rejects_oversized_input():
    with pytest.raises(ValidationError, match="Plan step 'inventory' input"):
        PlanStep(
            id="inventory",
            title="Inventory approved assets",
            action="asset_inventory",
            input={"data": "x" * (64 * 1024)},
        )


def test_payload_validator_rejects_non_string_object_keys():
    with pytest.raises(ValueError, match="keys must be strings"):
        validate_json_payload({1: "value"}, label="Test payload")


def test_task_create_rejects_overlong_description():
    with pytest.raises(ValidationError):
        TaskCreate(
            title="Overlong description",
            description="x" * 2001,
        )
