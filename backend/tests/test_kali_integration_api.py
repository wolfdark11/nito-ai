import pytest
from fastapi import HTTPException

from app.api import kali_integration as kali_api
from app.models.task import Task


class CapturingTaskManager:
    def __init__(self):
        self.created = []

    def create_task(self, data):
        task = Task(**data.model_dump())
        self.created.append(task)
        return task


def _evidence():
    return kali_api.KaliEvidenceInput.model_validate(
        {
            "target": "local-kali-host",
            "source": "kali_offline_export",
            "source_tool": "local-audit-export",
            "collected_at": "2026-12-24T10:00:00Z",
            "findings": [
                {
                    "title": "Audit logging is disabled",
                    "severity": "high",
                    "evidence": "audit_logging_enabled=false",
                }
            ],
        }
    )


def test_kali_intake_creates_pending_task_without_queueing(monkeypatch):
    manager = CapturingTaskManager()
    monkeypatch.setattr(kali_api, "task_manager", manager)

    task = kali_api.import_kali_evidence(_evidence(), principal="operator-1")

    assert task.status == "pending"
    assert task.agent_id == kali_api.AGENT_ID
    assert len(manager.created) == 1
    assert manager.created[0].input["parameters"]["source"] == "kali_offline_export"


def test_kali_intake_sanitizes_task_validation_errors(monkeypatch):
    class FailingTaskManager:
        def create_task(self, data):
            raise ValueError("Invalid api_key=private-intake-secret")

    monkeypatch.setattr(kali_api, "task_manager", FailingTaskManager())

    with pytest.raises(HTTPException) as exc:
        kali_api.import_kali_evidence(_evidence(), principal="operator-1")

    assert exc.value.status_code == 400
    assert "private-intake-secret" not in exc.value.detail
    assert "[REDACTED]" in exc.value.detail


def test_kali_intake_hides_unexpected_storage_errors(monkeypatch):
    class FailingTaskManager:
        def create_task(self, data):
            raise RuntimeError("database password=private-secret")

    monkeypatch.setattr(kali_api, "task_manager", FailingTaskManager())

    with pytest.raises(HTTPException) as exc:
        kali_api.import_kali_evidence(_evidence(), principal="operator-1")

    assert exc.value.status_code == 500
    assert exc.value.detail == "Kali evidence could not be accepted"
    assert "private-secret" not in exc.value.detail
