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


def test_execution_result_rejects_payload_over_size_limit():
    from app.models.execution import MAX_EXECUTION_RESULT_BYTES

    oversized = "x" * (MAX_EXECUTION_RESULT_BYTES + 1)
    with pytest.raises(ValidationError, match="cannot exceed"):
        ExecutionResult.model_validate({
            "success": True,
            "output": {"oversized": oversized},
        })


def test_execution_result_limits_artifact_count():
    from app.models.execution import MAX_EXECUTION_ARTIFACTS

    artifacts = [
        {"name": f"artifact-{index}", "kind": "report"}
        for index in range(MAX_EXECUTION_ARTIFACTS + 1)
    ]
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate({
            "success": True,
            "artifacts": artifacts,
        })


def test_execution_result_limits_summary_length():
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate({
            "success": True,
            "summary": "x" * 2001,
        })
