import pytest
from pydantic import ValidationError

from app.models.execution import ExecutionArtifact, ExecutionResult


def test_execution_result_accepts_legacy_executor_payload():
    payload = {
        "success": True,
        "executor": "legacy_executor",
        "message": "completed",
        "task": {"id": "task-1"},
    }

    result = ExecutionResult.model_validate(payload)

    assert result.success is True
    assert result.model_dump(mode="json", exclude_unset=True) == payload


def test_execution_result_validates_structured_artifacts():
    result = ExecutionResult.model_validate({
        "success": True,
        "summary": "Audit completed",
        "output": {"checks_passed": 3},
        "artifacts": [{
            "name": "audit-summary",
            "kind": "report",
            "location": "reports/audit-summary.json",
            "media_type": "application/json",
        }],
        "metadata": {"schema_version": 1},
    })

    assert result.artifacts[0].kind == "report"
    assert result.output["checks_passed"] == 3


def test_execution_result_rejects_malformed_artifact():
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate({
            "success": True,
            "artifacts": [{"name": "", "kind": "report"}],
        })


def test_execution_artifact_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        ExecutionArtifact.model_validate({
            "name": "report",
            "kind": "report",
            "unexpected": True,
        })
