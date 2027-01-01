"""HTTP-level coverage for offline browser observations carrying response headers.

These tests drive the real FastAPI application over loopback HTTP. They verify
that response headers submitted through the offline observation endpoint reach
passive Header/CORS analysis, that missing headers stay backward-compatible,
that malformed input is rejected by the header validator itself (not merely
rejected as an unknown field), and that sensitive headers never persist raw.
"""

import asyncio
import json
import threading
import time
from uuid import uuid4

import uvicorn

OPERATOR_KEY = "http-obs-key-0123456789abcdef0123456789"
OPERATOR_PRINCIPAL = "http-obs-operator"
SCOPE_DOMAIN = "app.example.test"
OBSERVATIONS_PATH = "/investigations/sessions/{}/browser/observations"
LIST_OBSERVATIONS_PATH = "/investigations/sessions/{}/observations"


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
    # Reset shared execution engine state so later tests start clean.
    from app.core.execution_engine import execution_engine

    try:
        if execution_engine.is_running:
            execution_engine.is_running = False
    finally:
        execution_engine.workers = []
        execution_engine.queued_task_ids.clear()
        execution_engine.queue = asyncio.Queue()
        execution_engine.agent_locks.clear()


def _create_session(client):
    plan_id = f"http-obs-plan-{uuid4().hex[:12]}"
    plan_payload = {
        "plan_id": plan_id,
        "goal": "HTTP observation header coverage",
        "authorized_scope": f"{SCOPE_DOMAIN} only",
        "authorization_confirmed": True,
        "steps": [
            {"id": "headers", "title": "Review headers", "action": "web_security_headers"}
        ],
    }
    status, _ = client.request("POST", "/orchestrator/plans", body=plan_payload)
    assert status == 201, _
    status, _ = client.request(
        "POST",
        f"/orchestrator/plans/{plan_id}/approve",
        body={"authorization_confirmed": True, "approval_note": "approved for test"},
    )
    assert status == 200, _
    status, session = client.request("POST", f"/orchestrator/plans/{plan_id}/sessions")
    assert status == 201, session
    return session["session_id"]


def _submit_headers(client, session_id, headers, *, include_headers=True):
    body = {
        "url": f"https://{SCOPE_DOMAIN}/",
        "html": "<html><head><title>t</title></head><body>hi</body></html>",
    }
    if include_headers:
        body["headers"] = headers
    return client.request(
        "POST", OBSERVATIONS_PATH.format(session_id), body=body
    )


def _error_codes(body):
    """Return the set of pydantic error types/fields reported by a 422 body."""
    if isinstance(body, dict) and isinstance(body.get("detail"), list):
        return {
            (item.get("type"), tuple(str(p) for p in item.get("loc", [])))
            for item in body["detail"]
        }
    return set()


# ---------------------------------------------------------------------------
# Happy path: headers reach passive Header/CORS analysis
# ---------------------------------------------------------------------------


def test_observation_with_headers_reaches_passive_analysis(monkeypatch):
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        headers = {
            "content-type": "text/html; charset=utf-8",
            "server": "nginx/1.18.0",
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        }
        status, obs = _submit_headers(client, session_id, headers)
        assert status == 201, obs

        status, result = client.request(
            "POST", f"/investigations/sessions/{session_id}/passive-analysis"
        )
        assert status == 201, result
        rule_ids = {item["rule_id"] for item in result["created"]}
        assert "headers.missing_csp" in rule_ids
        assert "cors.wildcard_with_credentials" in rule_ids
    finally:
        _stop(server, thread)


# ---------------------------------------------------------------------------
# Backward compatibility: submissions without headers still work
# ---------------------------------------------------------------------------


def test_missing_headers_backward_compatible(monkeypatch):
    """No headers must still store a page observation with empty headers and
    still run passive analysis without errors. The observation must not be
    dropped or rejected just because the optional field was omitted."""
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        status, obs = _submit_headers(client, session_id, None, include_headers=False)
        assert status == 201, obs

        # The stored page observation carries an empty header snapshot.
        status, stored = client.request(
            "GET", LIST_OBSERVATIONS_PATH.format(session_id)
        )
        assert status == 200, stored
        assert stored, "expected at least one stored observation"
        page_obs = next(item for item in stored if item["kind"] == "page")
        assert page_obs["data"]["response_headers"] == {}
        assert page_obs["data"]["url"] == f"https://{SCOPE_DOMAIN}/"

        # Passive analysis succeeds and produces only content-based rules.
        status, result = client.request(
            "POST", f"/investigations/sessions/{session_id}/passive-analysis"
        )
        assert status == 201, result
        assert isinstance(result["created"], list)
        # No header/CORS rule can fire when there is no header data.
        header_rules = {r for r in (i["rule_id"] for i in result["created"]) if r.startswith(("headers.", "cors."))}
        assert header_rules == set()
    finally:
        _stop(server, thread)


def test_explicit_empty_headers_object_is_equivalent_to_omitted(monkeypatch):
    """An explicit empty headers object must behave like an omitted field."""
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        status, obs = _submit_headers(client, session_id, {})
        assert status == 201, obs

        status, stored = client.request("GET", LIST_OBSERVATIONS_PATH.format(session_id))
        assert status == 200, stored
        page_obs = next(item for item in stored if item["kind"] == "page")
        assert page_obs["data"]["response_headers"] == {}
    finally:
        _stop(server, thread)


# ---------------------------------------------------------------------------
# Malformed input: the validator itself must reject, not Pydantic extra=forbid
# ---------------------------------------------------------------------------


def test_malformed_headers_rejected_by_validator_not_extra_forbidden(monkeypatch):
    """Each invalid header payload must be rejected with a validator error
    located on the headers field. An 'extra_forbidden' error means the payload
    was never validated as headers and the test would be vacuous."""
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        base = {"url": f"https://{SCOPE_DOMAIN}/", "html": "<html><body>hi</body></html>"}

        invalid_payloads = {
            "invalid header name": {"bad name": "v"},
            "non-string value": {"x-test": 123},
            "oversized value": {"server": "x" * 5000},
            "too many headers": {f"h{i}": "v" for i in range(100)},
            "empty header name": {"": "v"},
            "header name with spaces inside": {"X Y": "v"},
        }

        for label, headers in invalid_payloads.items():
            status, body = client.request(
                "POST",
                OBSERVATIONS_PATH.format(session_id),
                body={**base, "headers": headers},
            )
            assert status in (400, 422), (label, body)

            errors = _error_codes(body)
            assert errors, (label, "expected a structured validation error")
            # Must be a validation error on the headers field, not an
            # extra-forbidden rejection of the whole field.
            assert not any(
                err_type == "extra_forbidden" and loc == ("body", "headers")
                for err_type, loc in errors
            ), (label, "rejected as extra field, not by the header validator", body)
            assert any(
                loc == ("body", "headers") for _, loc in errors
            ), (label, "validation did not target the headers field", body)
    finally:
        _stop(server, thread)


def test_control_characters_in_header_values_rejected(monkeypatch):
    """CR/LF and other control characters must be rejected outright rather
    than being silently normalized on the way out."""
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        base = {"url": f"https://{SCOPE_DOMAIN}/", "html": "<html><body>hi</body></html>"}
        control_payloads = {
            "CRLF injection attempt": "nginx\r\nX-Injected: 1",
            "LF only": "nginx\nX-Injected: 1",
            "tab character": "nginx\t1.18.0",
            "null byte": "nginx\x00",
            "DEL character": "nginx\x7f",
            "carriage return": "nginx\r",
            "vertical tab": "nginx\v1.18.0",
        }
        for label, value in control_payloads.items():
            status, body = client.request(
                "POST",
                OBSERVATIONS_PATH.format(session_id),
                body={**base, "headers": {"server": value}},
            )
            assert status in (400, 422), (label, body)
            errors = _error_codes(body)
            assert any(loc == ("body", "headers") for _, loc in errors), (
                label,
                "control character was not rejected by the header validator",
                body,
            )
            assert not any(
                err_type == "extra_forbidden" and loc == ("body", "headers")
                for err_type, loc in errors
            ), (label, body)
    finally:
        _stop(server, thread)


def test_valid_header_value_with_spaces_and_punctuation_accepted(monkeypatch):
    """Legitimate values must still be accepted so the strict check does not
    over-reject real headers."""
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        headers = {
            "server": "nginx/1.18.0 (Ubuntu)",
            "content-type": "text/html; charset=utf-8",
            "cache-control": "public, max-age=3600",
            "expires": "Wed, 21 Oct 2026 07:28:00 GMT",
            "via": "1.1 proxy.example.test",
            "x-generator": "test-generator/1.0",
        }
        status, obs = _submit_headers(client, session_id, headers)
        assert status == 201, obs

        status, stored = client.request("GET", LIST_OBSERVATIONS_PATH.format(session_id))
        assert status == 200, stored
        page_obs = next(item for item in stored if item["kind"] == "page")
        stored_headers = page_obs["data"]["response_headers"]
        assert stored_headers["server"] == "nginx/1.18.0 (Ubuntu)"
        assert stored_headers["via"] == "1.1 proxy.example.test"
        assert stored_headers["x-generator"] == "test-generator/1.0"
        # Allowlist is exact: a non-allowlisted name must be dropped.
        assert "x-request-id" not in stored_headers
    finally:
        _stop(server, thread)


# ---------------------------------------------------------------------------
# Sensitive headers: excluded from the snapshot, allowlisted ones redacted
# ---------------------------------------------------------------------------


def test_sensitive_headers_excluded_and_allowlisted_redacted(monkeypatch):
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        # Deliberately not a live credential: a recognisable placeholder
        # that still matches the Stripe-shaped redaction pattern.
        secret = "sk_test_redactionfixture0123456789"
        headers = {
            "content-type": "text/html",
            "server": f"nginx {secret}",
            "x-powered-by": f"php/7.4 {secret}",
            "cookie": "session=secret-cookie",
            "authorization": "Bearer top-secret-token",
            "set-cookie": "sid=super-secret-cookie; HttpOnly",
            "x-custom-header": "drop-me",
        }
        status, _ = _submit_headers(client, session_id, headers)
        assert status == 201

        status, stored = client.request("GET", LIST_OBSERVATIONS_PATH.format(session_id))
        assert status == 200, stored
        assert stored, "expected at least one stored observation"
        page_obs = next(item for item in stored if item["kind"] == "page")
        stored_headers = page_obs["data"]["response_headers"]

        # Sensitive headers must be absent entirely, under any casing.
        for sensitive in ("cookie", "authorization", "set-cookie"):
            assert sensitive not in stored_headers, (sensitive, stored_headers)
            assert sensitive.upper() not in stored_headers, (sensitive, stored_headers)

        # Non-allowlisted headers are dropped.
        assert "x-custom-header" not in stored_headers

        # Allowlisted headers survive...
        assert stored_headers.get("server") == f"nginx [REDACTED:gitleaks:stripe-access-token]"
        assert stored_headers.get("x-powered-by") == (
            f"php/7.4 [REDACTED:gitleaks:stripe-access-token]"
        )
        # ...and the page content-type is preserved.
        assert stored_headers.get("content-type") == "text/html"

        # No secret appears anywhere in the stored observation payload.
        serialized = json.dumps(stored).lower()
        assert secret.lower() not in serialized, "secret leaked into stored observation"
        assert "super-secret-cookie" not in serialized
        assert "top-secret-token" not in serialized
        assert "secret-cookie" not in serialized
    finally:
        _stop(server, thread)


def test_sensitive_headers_not_persisted_in_database(monkeypatch):
    """End-to-end check that sensitive values never reach the persisted
    observation record, not just the API projection."""
    server, thread, client = _start_server(monkeypatch)
    try:
        session_id = _create_session(client)
        cookie_value = "super-secret-cookie-value"
        auth_value = "super-secret-auth-value"
        _submit_headers(
            client,
            session_id,
            {
                "server": "nginx",
                "cookie": f"session={cookie_value}",
                "authorization": f"Bearer {auth_value}",
            },
        )

        # Read the raw observation rows straight from the configured database
        # the same way the API reads them, then assert on the JSON payload.
        from app.core.database import database

        with database.connect() as conn:
            row = conn.execute(
                "SELECT data_json FROM investigation_observations "
                "WHERE session_id = ? ORDER BY rowid DESC LIMIT 1",
                (session_id,),
            ).fetchone()
        assert row is not None, "expected a stored observation"
        raw = row["data_json"].lower()
        assert cookie_value.lower() not in raw, "cookie leaked into storage"
        assert auth_value.lower() not in raw, "authorization leaked into storage"
        assert '"cookie"' not in raw and '"set-cookie"' not in raw
    finally:
        _stop(server, thread)