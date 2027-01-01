"""HTTP-level tests for the New Investigation backend setup endpoints.

They cover the read-only scope preflight, the dynamic capability catalog,
and the sanitized Web Application Audit -> Investigation Memory bridge.
"""

import asyncio
import json
import threading
import time
from uuid import uuid4

import uvicorn

OPERATOR_KEY = "new-inv-key-0123456789abcdef0123456789abcd"
OPERATOR_PRINCIPAL = "new-inv-operator"
SCOPE_DOMAIN = "app.example.test"
SECRET_FIXTURE = "sk_test_redactionfixture0123456789"
GENERAL_ACTIONS = ["asset_inventory", "web_application_audit", "report_generation"]
EXPECTED_TYPE_IDS = {
    "general_web_security",
    "xss",
    "sql_injection",
    "authentication_authorization",
    "api_security",
    "csrf",
    "cors",
    "security_headers",
    "cookie_security",
    "information_disclosure",
    "open_redirect",
    "tls_configuration",
    "configuration_security",
}


class Client:
    def __init__(self, port: int) -> None:
        self.port = port

    def request(self, method, path, *, body=None, key=OPERATOR_KEY):
        import http.client

        headers = {}
        payload = None
        if key is not None:
            headers["X-Nito-Approval-Key"] = key
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
        finally:
            conn.close()
        parsed = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = raw.decode("utf-8", errors="replace")
        return status, parsed


def _start_server(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", OPERATOR_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", OPERATOR_PRINCIPAL)
    monkeypatch.setenv("NITO_SECURITY_ALLOWED_DOMAINS", SCOPE_DOMAIN)
    monkeypatch.setenv("NITO_AI_CLOUD_ENABLED", "false")
    monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "false")
    monkeypatch.delenv("NITO_BROWSER_AUTOMATION_ENABLED", raising=False)
    monkeypatch.delenv("NITO_ACTIVE_TESTING_ENABLED", raising=False)

    from app.main import app

    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error", lifespan="on")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if not thread.is_alive():
            raise AssertionError("server exited during startup")
        if time.monotonic() > deadline:
            raise AssertionError("server did not start in time")
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]
    return server, thread, Client(port)


def _stop(server, thread):
    server.should_exit = True
    server.force_exit = True
    thread.join(timeout=30)
    time.sleep(0.2)
    from app.core.execution_engine import execution_engine

    try:
        if execution_engine.is_running:
            execution_engine.is_running = False
    finally:
        execution_engine.workers = []
        execution_engine.queued_task_ids.clear()
        execution_engine.queue = asyncio.Queue()
        execution_engine.agent_locks.clear()


def _create_general_flow(client, target=SCOPE_DOMAIN):
    plan_id = f"inv-plan-{uuid4().hex[:12]}"
    payload = {
        "plan_id": plan_id,
        "goal": "New investigation API test",
        "authorized_scope": f"{target} only",
        "authorization_confirmed": True,
        "steps": [
            {
                "id": "asset_inventory",
                "title": "Collect passive DNS inventory",
                "action": "asset_inventory",
                "input": {"target": target},
            },
            {
                "id": "web_application_audit",
                "title": "Review web application response security",
                "action": "web_application_audit",
                "input": {"target": target},
            },
            {
                "id": "report",
                "title": "Generate security assessment report",
                "action": "report_generation",
                "depends_on": ["asset_inventory", "web_application_audit"],
                "input": {"target": target, "findings": []},
            },
        ],
    }
    status, plan = client.request("POST", "/orchestrator/plans", body=payload)
    assert status == 201, plan
    status, _ = client.request(
        "POST",
        f"/orchestrator/plans/{plan_id}/approve",
        body={
            "authorization_confirmed": True,
            "approval_note": "Approved for test scope.",
        },
    )
    assert status == 200, _
    status, session = client.request(
        "POST", f"/orchestrator/plans/{plan_id}/sessions"
    )
    assert status == 201, session
    session_id = session["session_id"]
    status, run = client.request(
        "POST", f"/orchestrator/sessions/{session_id}/runs"
    )
    assert status == 201, run
    run_id = run["run_id"]
    status, tasks = client.request(
        "POST", f"/orchestrator/runs/{run_id}/materialize"
    )
    assert status == 200, tasks
    audit_task = next(
        task
        for task in tasks
        if task["input"].get("step_id") == "web_application_audit"
    )
    return {
        "plan_id": plan_id,
        "session_id": session_id,
        "run_id": run_id,
        "tasks": tasks,
        "audit_task": audit_task,
    }


def _complete_task(task_id, *, target=SCOPE_DOMAIN, headers=None):
    from app.services.task_manager import task_manager

    task_manager.assign_agent(task_id, "nito-web-application-audit-001")
    task_manager.update_status(task_id, "queued")
    task_manager.update_status(task_id, "running")
    payload_headers = headers if headers is not None else {
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
        "strict-transport-security": "max-age=31536000",
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
        "server": f"nginx/1.18.0 {SECRET_FIXTURE}",
        "set-cookie": "session=abc123; Path=/",
        "cookie": "leak=1",
    }
    task_manager.update_status(
        task_id,
        "completed",
        result={
            "success": True,
            "summary": "Completed a read-only HTTPS application review",
            "output": {
                "audit_type": "read_only_web_application_response",
                "target": target,
                "final_host": target,
                "status_code": 200,
                "redirect_count": 0,
                "headers": payload_headers,
                "missing_security_headers": [],
                "cookie_count": 1,
                "findings": [],
            },
        },
    )


def test_scope_preflight_allows_in_scope_and_rejects_other_targets(monkeypatch):
    server, thread, client = _start_server(monkeypatch)
    try:
        status, body = client.request(
            "POST",
            "/investigations/scope/preflight",
            body={"target": "https://app.example.test/"},
        )
        assert status == 200, body
        assert body["in_scope"] is True
        assert body["normalized_domain"] == "app.example.test"
        assert body["policy_authority"] == "server_configuration"

        rejected = [
            "https://other.example.test",
            "http://app.example.test",
            "https://app.example.test/path",
            "https://app.example.test?a=1",
            "https://user:pass@app.example.test",
            "https://app.example.test:8443",
            "127.0.0.1",
        ]
        for target in rejected:
            status, body = client.request(
                "POST",
                "/investigations/scope/preflight",
                body={"target": target},
            )
            assert status == 200, (target, body)
            assert body["in_scope"] is False, target
            assert body["reason"], target

        status, _ = client.request(
            "POST",
            "/investigations/scope/preflight",
            body={"target": SCOPE_DOMAIN},
            key=None,
        )
        assert status in (401, 403)

        status, plans = client.request("GET", "/orchestrator/plans")
        assert status == 200
        assert plans == []

        monkeypatch.delenv("NITO_SECURITY_ALLOWED_DOMAINS")
        status, body = client.request(
            "POST",
            "/investigations/scope/preflight",
            body={"target": SCOPE_DOMAIN},
        )
        assert status == 200, body
        assert body["in_scope"] is False
        assert "not configured" in body["reason"]
    finally:
        _stop(server, thread)


def test_capabilities_are_dynamic_and_do_not_expose_secrets(monkeypatch):
    server, thread, client = _start_server(monkeypatch)
    try:
        monkeypatch.setenv(
            "NITO_SECURITY_ALLOWED_DOMAINS", f"{SCOPE_DOMAIN},api.example.test"
        )
        monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
        monkeypatch.setenv("NITO_AI_OPENAI_API_KEY", "configured-key-value")
        status, body = client.request("GET", "/investigations/capabilities")
        assert status == 200, body
        assert body["scope_configured"] is True
        assert body["active_scope_domain_count"] == 2
        assert body["active_testing_enabled"] is True
        module_ids = {item["module_id"] for item in body["active_testing_modules"]}
        assert "security_headers" in module_ids
        assert len(module_ids) == 10

        types = {item["id"]: item for item in body["investigation_types"]}
        assert set(types) == EXPECTED_TYPE_IDS
        general = types["general_web_security"]
        assert general["runnable"] is True
        assert [step["action"] for step in general["plan_steps"]] == GENERAL_ACTIONS
        report_step = next(
            step for step in general["plan_steps"] if step["action"] == "report_generation"
        )
        assert report_step["depends_on"] == ["asset_inventory", "web_application_audit"]
        assert report_step["input_defaults"] == {"findings": []}
        assert types["xss"]["requires_active_testing"] is True
        assert types["xss"]["runnable"] is False
        assert types["sql_injection"]["status"] == "planned"
        assert types["configuration_security"]["status"] == "passive_only"

        options = {item["id"]: item for item in body["options"]}
        assert options["passive_analysis"]["available"] is True
        assert options["passive_analysis"]["used_in_workflow"] is True
        assert options["browser_research"]["available"] is False
        assert options["browser_research"]["reason"]

        providers = {item["name"]: item for item in body["ai_providers"]}
        assert providers["openai"]["enabled"] is True
        dumped = json.dumps(body)
        assert "configured-key-value" not in dumped
        assert "api_key" not in dumped
        assert set(providers["openai"]) == {"name", "kind", "model", "enabled"}

        monkeypatch.setenv("NITO_BROWSER_AUTOMATION_ENABLED", "true")
        monkeypatch.delenv("NITO_SECURITY_ALLOWED_DOMAINS")
        monkeypatch.setenv("NITO_AI_REPORTING_ENABLED", "true")
        status, changed = client.request("GET", "/investigations/capabilities")
        assert status == 200, changed
        assert changed["scope_configured"] is False
        changed_options = {item["id"]: item for item in changed["options"]}
        assert changed_options["browser_research"]["available"] is True
        assert changed_options["ai_assisted_report"]["available"] is True

        status, _ = client.request(
            "GET", "/investigations/capabilities", key=None
        )
        assert status in (401, 403)
    finally:
        _stop(server, thread)


def test_web_audit_bridge_imports_sanitized_observation_for_passive_analysis(
    monkeypatch,
):
    server, thread, client = _start_server(monkeypatch)
    try:
        flow = _create_general_flow(client)
        _complete_task(flow["audit_task"]["id"])

        status, result = client.request(
            "POST",
            f"/investigations/sessions/{flow['session_id']}/imports/web-application-audit",
            body={"task_id": flow["audit_task"]["id"]},
        )
        assert status == 201, result
        assert result["session_id"] == flow["session_id"]
        assert result["target"] == SCOPE_DOMAIN
        assert len(result["created_observation_ids"]) == 1

        status, observations = client.request(
            "GET", f"/investigations/sessions/{flow['session_id']}/observations"
        )
        assert status == 200, observations
        assert len(observations) == 1
        observation = observations[0]
        assert observation["kind"] == "page"
        assert observation["target"] == SCOPE_DOMAIN
        data = observation["data"]
        assert data["source"] == "web_application_audit"
        assert data["source_task_id"] == flow["audit_task"]["id"]
        headers = data["response_headers"]
        assert headers["x-frame-options"] == "DENY"
        assert headers["access-control-allow-origin"] == "*"
        assert "[REDACTED:gitleaks:stripe-access-token]" in headers["server"]
        assert "set-cookie" not in headers
        assert "cookie" not in headers
        serialized = json.dumps(observations)
        assert SECRET_FIXTURE not in serialized
        assert "abc123" not in serialized
        assert "leak=1" not in serialized

        status, analysis = client.request(
            "POST",
            f"/investigations/sessions/{flow['session_id']}/passive-analysis",
        )
        assert status == 201, analysis
        rule_ids = {item["rule_id"] for item in analysis["created"]}
        assert "cors.wildcard_with_credentials" in rule_ids
    finally:
        _stop(server, thread)


def test_web_audit_bridge_rejects_unowned_incomplete_and_out_of_scope_tasks(
    monkeypatch,
):
    server, thread, client = _start_server(monkeypatch)
    try:
        flow_a = _create_general_flow(client)
        flow_b = _create_general_flow(client)
        audit_a = flow_a["audit_task"]["id"]
        audit_b = flow_b["audit_task"]["id"]
        asset_a = next(
            task
            for task in flow_a["tasks"]
            if task["input"].get("step_id") == "asset_inventory"
        )["id"]
        from app.services.task_manager import task_manager

        task_manager.assign_agent(asset_a, "nito-asset-inventory-001")
        task_manager.assign_agent(audit_a, "nito-web-application-audit-001")

        status, body = client.request(
            "POST",
            f"/investigations/sessions/{flow_a['session_id']}/imports/web-application-audit",
            body={"task_id": audit_a},
        )
        assert status == 400, body
        assert "not completed" in body["detail"]

        status, body = client.request(
            "POST",
            f"/investigations/sessions/{flow_a['session_id']}/imports/web-application-audit",
            body={"task_id": asset_a},
        )
        assert status == 400, body
        assert "not a web application audit task" in body["detail"]

        status, body = client.request(
            "POST",
            f"/investigations/sessions/{flow_a['session_id']}/imports/web-application-audit",
            body={"task_id": "missing-task-id"},
        )
        assert status == 404, body

        status, body = client.request(
            "POST",
            "/investigations/sessions/missing-session/imports/web-application-audit",
            body={"task_id": audit_a},
        )
        assert status == 404, body

        _complete_task(audit_a)
        status, body = client.request(
            "POST",
            f"/investigations/sessions/{flow_b['session_id']}/imports/web-application-audit",
            body={"task_id": audit_a},
        )
        assert status == 400, body
        assert "does not belong" in body["detail"]

        _complete_task(audit_b, target="evil.example.test")
        status, body = client.request(
            "POST",
            f"/investigations/sessions/{flow_b['session_id']}/imports/web-application-audit",
            body={"task_id": audit_b},
        )
        assert status == 403, body

        monkeypatch.delenv("NITO_SECURITY_ALLOWED_DOMAINS")
        status, body = client.request(
            "POST",
            f"/investigations/sessions/{flow_a['session_id']}/imports/web-application-audit",
            body={"task_id": audit_a},
        )
        assert status == 403, body
    finally:
        _stop(server, thread)
