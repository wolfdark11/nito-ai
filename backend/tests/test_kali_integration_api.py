import asyncio

import pytest
from fastapi import HTTPException, Request

from app.api import kali_integration as kali_api
from app.models.task import Task, TaskCreate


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
            "target": "kali.example.test",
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

    task = kali_api.import_kali_evidence(_evidence().model_dump(), principal="operator-1")

    assert task.status == "pending"
    assert task.agent_id == kali_api.AGENT_ID
    assert len(manager.created) == 1
    assert manager.created[0].input["parameters"]["source"] == "kali_offline_export"
    assert manager.created[0].input["submitted_by"] == "operator-1"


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


@pytest.mark.anyio
async def test_kali_intake_task_executes_offline_import_end_to_end():
    from app.agents.kali_evidence_import import (
        AGENT_ID,
        register_kali_evidence_import,
    )
    from app.agents.registry import registry
    from app.core.execution_engine import ExecutionEngine
    from app.executors.registry import executor_registry
    from app.services.task_manager import task_manager

    engine = ExecutionEngine(max_workers=1)
    register_kali_evidence_import(registry, engine)
    task = None

    try:
        task = task_manager.create_task(
            TaskCreate(
                title="Import reviewed Kali evidence",
                agent_id=AGENT_ID,
                input={"parameters": _evidence().model_dump()},
            )
        )
        task_manager.update_status(task.id, "queued")
        await engine.start()
        await engine.enqueue_task(task.id)
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        completed = task_manager.get_task(task.id)
        assert completed.status == "completed"
        assert completed.result["output"]["audit_type"] == "kali_offline_evidence_import"
        assert completed.result["output"]["finding_count"] == 1
        assert completed.result["metadata"]["network_activity"] is False
        assert completed.result["metadata"]["shell_commands_executed"] is False

        from app.agents.registry import Agent
        from app.agents.report_generation import execute_report_generation

        report_task = Task(
            title="Generate report from imported Kali evidence",
            input={
                "parameters": {
                    "target": "kali.example.test",
                    "findings": [],
                },
                "dependency_results": {
                    "kali-import": {
                        "task_id": completed.id,
                        "agent_id": AGENT_ID,
                        "result": completed.result,
                    }
                },
            },
        )
        report = await execute_report_generation(
            Agent(id="nito-report-test", name="Report Generator"),
            report_task,
        )
        assert report["output"]["finding_count"] == 1
        assert "Audit logging is disabled" in report["output"]["report_markdown"]
        assert "## Evidence Provenance Warning" in report["output"]["report_markdown"]
        assert "not been independently verified" in report["output"]["report_markdown"]
        assert report["output"]["unverified_evidence_sources"] == [
            {
                "step_id": "kali-import",
                "agent_id": AGENT_ID,
                "source_tool": "local-audit-export",
            }
        ]
    finally:
        await engine.stop()
        executor_registry.unregister(AGENT_ID)



def test_kali_intake_does_not_echo_invalid_secret_values(monkeypatch):
    payload = _evidence().model_dump()
    payload["unexpected"] = "api_key=must-not-be-reflected"

    with pytest.raises(HTTPException) as exc:
        kali_api.import_kali_evidence(payload, principal="operator-1")

    assert exc.value.status_code == 422
    assert exc.value.detail == "Kali evidence payload is invalid"
    assert "must-not-be-reflected" not in exc.value.detail


def _request_with_body(body: bytes, content_type: bytes = b"application/json") -> Request:
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/integrations/kali/evidence",
            "headers": [(b"content-type", content_type)],
        },
        receive,
    )


@pytest.mark.anyio
async def test_kali_intake_rejects_oversized_body_before_json_parsing():
    request = _request_with_body(
        b" " * (kali_api.MAX_EVIDENCE_REQUEST_BYTES + 1)
    )

    with pytest.raises(HTTPException) as exc:
        await kali_api._read_bounded_json(request)

    assert exc.value.status_code == 413
    assert "size limit" in exc.value.detail


@pytest.mark.anyio
async def test_kali_intake_rejects_non_json_content_type():
    request = _request_with_body(b"{}", content_type=b"text/plain")

    with pytest.raises(HTTPException) as exc:
        await kali_api._read_bounded_json(request)

    assert exc.value.status_code == 415


@pytest.mark.anyio
async def test_kali_intake_rejects_malformed_json_without_reflecting_body():
    request = _request_with_body(b'{"api_key":"do-not-reflect",')

    with pytest.raises(HTTPException) as exc:
        await kali_api._read_bounded_json(request)

    assert exc.value.status_code == 400
    assert "do-not-reflect" not in exc.value.detail
