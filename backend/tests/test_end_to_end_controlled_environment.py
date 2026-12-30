"""End-to-end validation on a real local HTTP server with controlled fixtures.

This test starts the FastAPI application with its real lifespan on a random
loopback port, uses the isolated temporary SQLite database from conftest, and
drives the complete operator journey over HTTP. It performs no external
network access and uses only local fixture files.
"""

import http.client
import json
import threading
import time
from pathlib import Path
from uuid import uuid4

import uvicorn

FIXTURES = Path(__file__).parent / "fixtures" / "e2e"
OPERATOR_KEY = "e2e-operator-key-0123456789abcdef0123456789"
OPERATOR_PRINCIPAL = "e2e-operator"
SCOPE_DOMAIN = "app.example.test"
TARGET_URL = f"https://{SCOPE_DOMAIN}/"
LOGIN_URL = f"https://{SCOPE_DOMAIN}/login"
OUT_OF_SCOPE_URL = "https://outside.example.test/"
TERMINAL_TASK_STATUSES = {"completed", "failed", "cancelled"}


def _load_json(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _load_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class LocalOperatorClient:
    """Small standard-library HTTP client for the local test server."""

    def __init__(self, port: int) -> None:
        self.port = port

    def request(
        self,
        method: str,
        path: str,
        *,
        body=None,
        key: str | None = OPERATOR_KEY,
        content_type: str = "application/json",
    ):
        headers = {}
        if key is not None:
            headers["X-Nito-Approval-Key"] = key
        payload = None
        if body is not None:
            if isinstance(body, (bytes, bytearray)):
                payload = bytes(body)
            elif isinstance(body, str):
                payload = body.encode("utf-8")
            else:
                payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = content_type
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=10,
        )
        try:
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            status = response.status
        finally:
            connection.close()
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = raw.decode("utf-8", errors="replace")
        else:
            parsed = None
        return status, parsed

    def wait_for_task(self, task_id: str, timeout: float = 20.0) -> dict:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            status, task = self.request("GET", f"/tasks/{task_id}")
            assert status == 200, task
            last = task
            if task["status"] in TERMINAL_TASK_STATUSES:
                return task
            time.sleep(0.05)
        raise AssertionError(f"Task {task_id} did not finish in time: {last}")


def test_controlled_end_to_end_operator_journey(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", OPERATOR_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", OPERATOR_PRINCIPAL)
    monkeypatch.setenv("NITO_SECURITY_ALLOWED_DOMAINS", SCOPE_DOMAIN)
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "false")
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "false")
    monkeypatch.delenv("NITO_BROWSER_AUTOMATION_ENABLED", raising=False)

    from app.main import app

    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_level="error",
            lifespan="on",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        startup_deadline = time.monotonic() + 20
        while not server.started:
            if not thread.is_alive():
                raise AssertionError("Local test server exited during startup")
            if time.monotonic() > startup_deadline:
                raise AssertionError("Local test server did not start in time")
            time.sleep(0.05)

        port = server.servers[0].sockets[0].getsockname()[1]
        client = LocalOperatorClient(port)

        # Liveness and readiness run through the real application lifespan.
        status, payload = client.request("GET", "/health", key=None)
        assert status == 200
        assert payload["status"] == "healthy"

        status, payload = client.request("GET", "/ready", key=None)
        assert status == 200
        assert payload == {"status": "ready"}

        # Operator endpoints fail closed without a valid key.
        status, _ = client.request("GET", "/orchestrator/plans", key=None)
        assert status == 401
        status, _ = client.request(
            "GET",
            "/orchestrator/plans",
            key="wrong-operator-key-0123456789abcdef",
        )
        assert status == 401

        # Create, approve, and materialize a fixture-backed plan.
        plan_id = f"e2e-plan-{uuid4().hex[:12]}"
        plan_payload = {
            "plan_id": plan_id,
            "goal": "Validate the complete controlled operator workflow",
            "authorized_scope": f"{SCOPE_DOMAIN} local fixture only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "configuration",
                    "title": "Review the fixture configuration snapshot",
                    "action": "configuration_audit",
                    "input": _load_json("configuration_snapshot.json"),
                },
                {
                    "id": "report",
                    "title": "Generate the fixture security report",
                    "action": "report_generation",
                    "depends_on": ["configuration"],
                    "input": {"target": SCOPE_DOMAIN, "findings": []},
                },
            ],
        }

        status, validation = client.request(
            "POST",
            "/orchestrator/plans/validate",
            body=plan_payload,
            key=None,
        )
        assert status == 200
        assert validation["valid"] is True
        assert validation["execution_order"] == ["configuration", "report"]
        assert validation["executable"] is False

        status, stored_plan = client.request(
            "POST",
            "/orchestrator/plans",
            body=plan_payload,
        )
        assert status == 201
        assert stored_plan["status"] == "pending_approval"
        assert stored_plan["approval"] is None
        assert stored_plan["executable"] is False

        status, approved_plan = client.request(
            "POST",
            f"/orchestrator/plans/{plan_id}/approve",
            body={
                "authorization_confirmed": True,
                "approval_note": "Owner approved the controlled fixture scope.",
            },
        )
        assert status == 200
        assert approved_plan["status"] == "approved"
        assert approved_plan["approval"]["approved_by"] == OPERATOR_PRINCIPAL

        status, session = client.request(
            "POST",
            f"/orchestrator/plans/{plan_id}/sessions",
        )
        assert status == 201
        session_id = session["session_id"]

        status, run = client.request(
            "POST",
            f"/orchestrator/sessions/{session_id}/runs",
        )
        assert status == 201
        run_id = run["run_id"]

        status, materialized = client.request(
            "POST",
            f"/orchestrator/runs/{run_id}/materialize",
        )
        assert status == 200
        assert len(materialized) == 2
        assert all(task["status"] == "pending" for task in materialized)

        tasks_by_step = {}
        completed_progress = None
        for _ in range(8):
            status, progress = client.request(
                "POST",
                f"/orchestrator/runs/{run_id}/advance",
            )
            assert status == 200, progress
            if progress["action"] == "completed":
                completed_progress = progress
                break
            assert progress["action"] == "dispatched", progress
            task = client.wait_for_task(progress["task_id"])
            assert task["status"] == "completed", task
            tasks_by_step[progress["active_step_id"]] = task

        assert completed_progress is not None, "Plan run did not complete"
        assert completed_progress["run"]["status"] == "completed"
        assert [step["status"] for step in completed_progress["run"]["steps"]] == [
            "completed",
            "completed",
        ]
        assert set(tasks_by_step) == {"configuration", "report"}

        configuration_task = tasks_by_step["configuration"]
        report_task = tasks_by_step["report"]
        configuration_output = configuration_task["result"]["output"]
        assert configuration_output["target"] == SCOPE_DOMAIN
        finding_titles = {
            finding["title"] for finding in configuration_output["findings"]
        }
        assert finding_titles == {
            "Debug mode is enabled",
            "Default credentials are enabled",
            "Multi-factor authentication is not required",
        }

        report_output = report_task["result"]["output"]
        assert report_output["finding_count"] == 3
        report_markdown = report_output["report_markdown"]
        assert "**Findings:** 3" in report_markdown
        assert "## Severity Summary" in report_markdown
        assert "## Findings" in report_markdown
        assert "Debug mode is enabled" in report_markdown
        assert "Default credentials are enabled" in report_markdown
        assert "Multi-factor authentication is not required" in report_markdown
        assert report_output["ai_synthesis_status"] == "not_requested"

        status, history = client.request(
            "GET",
            f"/tasks/{report_task['id']}/history",
        )
        assert status == 200
        assert history
        assert history[0]["status"] == "completed"

        # Record controlled browser page fixtures into Investigation Memory.
        status, browser_status = client.request(
            "GET",
            "/investigations/browser/status",
        )
        assert status == 200
        assert browser_status == {"automation_enabled": False}

        status, support_observations = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/browser/observations",
            body={
                "url": TARGET_URL,
                "html": _load_text("support_portal.html"),
            },
        )
        assert status == 201
        assert {item["kind"] for item in support_observations} == {"page", "form"}
        assert all(item["target"] == SCOPE_DOMAIN for item in support_observations)

        status, login_observations = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/browser/observations",
            body={
                "url": LOGIN_URL,
                "html": _load_text("login.html"),
            },
        )
        assert status == 201
        assert {item["kind"] for item in login_observations} == {"page", "form"}

        status, out_of_scope = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/browser/observations",
            body={
                "url": OUT_OF_SCOPE_URL,
                "html": "<html><title>Out of scope</title></html>",
            },
        )
        assert status == 403
        assert OUT_OF_SCOPE_URL not in json.dumps(out_of_scope)

        status, observations = client.request(
            "GET",
            f"/investigations/sessions/{session_id}/observations",
        )
        assert status == 200
        assert len(observations) == 4

        # Discovery, hypotheses, debate, and the evidence gate.
        status, site_map = client.request(
            "GET",
            f"/investigations/sessions/{session_id}/discovery",
        )
        assert status == 200
        assert sorted(page["url"] for page in site_map["pages"]) == sorted(
            [TARGET_URL, LOGIN_URL]
        )
        assert site_map["explored_paths"] == ["/", "/login"]
        assert {"/search", "/.env"}.issubset(set(site_map["unexplored_paths"]))
        assert "authentication" in {
            area["area"] for area in site_map["feature_areas"]
        }

        status, generated = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/hypotheses/generate",
        )
        assert status == 201
        assert generated["created"]
        assert all(
            hypothesis["status"] == "discovered"
            for hypothesis in generated["created"]
        )
        assert all(
            hypothesis["created_by"] == OPERATOR_PRINCIPAL
            for hypothesis in generated["created"]
        )
        generated_titles = {item["title"] for item in generated["created"]}
        assert any(title.startswith("File upload at /support/upload") for title in generated_titles)
        assert any(title.startswith("Authentication form at /login") for title in generated_titles)

        status, regenerated = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/hypotheses/generate",
        )
        assert status == 201
        assert regenerated["created"] == []
        assert regenerated["skipped_duplicates"] == len(generated["created"])

        hypothesis = next(
            item
            for item in generated["created"]
            if item["title"].startswith("File upload at /support/upload")
        )
        hypothesis_id = hypothesis["hypothesis_id"]

        status, loop_plan = client.request(
            "GET",
            f"/investigations/sessions/{session_id}/research-loop",
        )
        assert status == 200
        assert loop_plan["stage"] == "debate"
        assert "debate" in loop_plan["remaining_actions"]

        status, debate = client.request(
            "POST",
            f"/investigations/hypotheses/{hypothesis_id}/debate",
        )
        assert status == 201
        assert debate["status"] == "discovered"
        assert debate["critiques"]
        assert debate["disagreements"]

        status, debated_detail = client.request(
            "GET",
            f"/investigations/hypotheses/{hypothesis_id}",
        )
        assert status == 200
        debate_evidence = [
            item
            for item in debated_detail["evidence"]
            if item["content"].get("source") == "hypothesis_debate"
        ]
        assert debate_evidence
        assert all(item["provenance"] == "inferred" for item in debate_evidence)

        status, verification = client.request(
            "GET",
            f"/investigations/hypotheses/{hypothesis_id}/verification",
        )
        assert status == 200
        assert verification["can_verify"] is False
        assert any(
            "Observed citation for legacy." in item
            for item in verification["observations"]
        )
        assert verification["verified_findings"] == []
        assert verification["status"] == "discovered"

        status, loop_step = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/research-loop/step",
        )
        assert status == 201
        assert loop_step["action"] == "debate"
        assert loop_step["outcome"] == "action_taken"

        status, unchanged = client.request(
            "GET",
            f"/investigations/hypotheses/{hypothesis_id}",
        )
        assert status == 200
        assert unchanged["status"] == "discovered"

        # Only observed supporting evidence opens the verified gate.
        status, evidence = client.request(
            "POST",
            f"/investigations/hypotheses/{hypothesis_id}/evidence",
            body={
                "kind": "http_response",
                "stance": "supports",
                "provenance": "observed",
                "summary": "Fixture response confirmed the upload form accepts a receipt file.",
            },
        )
        assert status == 201
        assert evidence["provenance"] == "observed"

        status, under_review = client.request(
            "POST",
            f"/investigations/hypotheses/{hypothesis_id}/status",
            body={"status": "under_review"},
        )
        assert status == 200
        assert under_review["status"] == "under_review"

        status, verification = client.request(
            "GET",
            f"/investigations/hypotheses/{hypothesis_id}/verification",
        )
        assert status == 200
        assert verification["can_verify"] is True
        assert verification["observations"]
        assert verification["verified_findings"] == []

        status, verified = client.request(
            "POST",
            f"/investigations/hypotheses/{hypothesis_id}/status",
            body={"status": "verified"},
        )
        assert status == 200
        assert verified["status"] == "verified"

        status, verification = client.request(
            "GET",
            f"/investigations/hypotheses/{hypothesis_id}/verification",
        )
        assert status == 200
        assert verification["verified_findings"]
        flag_codes = {flag["code"] for flag in verification["flags"]}
        assert "verified_without_observed_support" not in flag_codes

        # Kali offline import: redaction, operator-supplied bridge, and no bypass.
        kali_payload = _load_json("kali_offline_export.json")
        status, kali_task = client.request(
            "POST",
            "/integrations/kali/evidence",
            body=kali_payload,
        )
        assert status == 201
        assert kali_task["status"] == "pending"
        assert kali_task["agent_id"] == "nito-kali-evidence-import-001"

        status, queued = client.request(
            "POST",
            f"/tasks/{kali_task['id']}/queue",
        )
        assert status == 200
        assert queued["status"] == "queued"

        completed_kali = client.wait_for_task(kali_task["id"])
        assert completed_kali["status"] == "completed"
        kali_result = completed_kali["result"]
        kali_output = kali_result["output"]
        assert kali_output["finding_count"] == 1
        assert kali_output["evidence_trust"] == "operator_supplied_unverified"
        assert "[REDACTED]" in kali_output["findings"][0]["evidence"]
        assert "local-test-secret" not in json.dumps(kali_result)

        status, bridged = client.request(
            "POST",
            f"/investigations/sessions/{session_id}/imports/kali",
            body={"task_id": completed_kali["id"]},
        )
        assert status == 201
        assert bridged["target"] == SCOPE_DOMAIN
        assert len(bridged["created"]) == 1
        assert len(bridged["evidence_ids"]) == 1
        assert "local-test-secret" not in json.dumps(bridged)
        kali_hypothesis = bridged["created"][0]
        assert kali_hypothesis["status"] == "discovered"
        kali_hypothesis_id = kali_hypothesis["hypothesis_id"]

        status, _ = client.request(
            "POST",
            f"/investigations/hypotheses/{kali_hypothesis_id}/status",
            body={"status": "under_review"},
        )
        assert status == 200

        status, bridge_verification = client.request(
            "GET",
            f"/investigations/hypotheses/{kali_hypothesis_id}/verification",
        )
        assert status == 200
        assert bridge_verification["can_verify"] is False
        assert bridge_verification["verified_findings"] == []
        bridge_flags = {flag["code"] for flag in bridge_verification["flags"]}
        assert "operator_supplied_evidence_present" in bridge_flags

        status, rejected = client.request(
            "POST",
            f"/investigations/hypotheses/{kali_hypothesis_id}/status",
            body={"status": "verified"},
        )
        assert status == 409
        assert "local-test-secret" not in json.dumps(rejected)

        status, still_unverified = client.request(
            "GET",
            f"/investigations/hypotheses/{kali_hypothesis_id}",
        )
        assert status == 200
        assert still_unverified["status"] == "under_review"

        # Dashboard reads expose live state without task payloads or secrets.
        status, summary = client.request("GET", "/dashboard/summary")
        assert status == 200
        assert summary["plans"]["total"] == 1
        assert summary["plans"]["approved"] == 1
        assert summary["runs"]["total"] == 1
        assert summary["runs"]["completed"] == 1
        assert summary["tasks"]["total"] == 3
        assert summary["tasks"]["completed"] == 3
        assert summary["execution_engine"]["is_running"] is True
        assert summary["execution_engine"]["worker_count"] == 2

        status, dashboard_runs = client.request("GET", "/dashboard/runs")
        assert status == 200
        assert any(
            item["run_id"] == run_id and item["status"] == "completed"
            for item in dashboard_runs
        )

        status, dashboard_plans = client.request("GET", "/dashboard/plans")
        assert status == 200
        assert any(item["plan_id"] == plan_id for item in dashboard_plans)

        status, dashboard_tasks = client.request("GET", "/dashboard/tasks")
        assert status == 200
        assert len(dashboard_tasks) == 3
        assert "local-test-secret" not in json.dumps(dashboard_tasks)
        assert "report_markdown" not in json.dumps(dashboard_tasks)

        status, recent_activity = client.request(
            "GET",
            "/dashboard/recent-activity",
        )
        assert status == 200
        assert recent_activity
        assert "local-test-secret" not in json.dumps(recent_activity)
    finally:
        server.should_exit = True
        thread.join(timeout=20)
        assert not thread.is_alive(), "Local test server did not stop cleanly"
