import http.client

import pytest

from app.agents.registry import Agent
from app.agents.web_security_headers import (
    AGENT_ID,
    execute_web_security_headers,
    register_web_security_headers,
)
from app.core.scope import SCOPE_ENV_VAR
from app.models.execution import ExecutionResult
from app.models.task import Task


class FakeResponse:
    def __init__(self, status, headers=None, location=None):
        self.status = status
        self._headers = headers or []
        self._location = location
        self.closed = False

    def getheaders(self):
        return self._headers

    def getheader(self, name):
        if name.casefold() == "location":
            return self._location
        return None

    def close(self):
        self.closed = True


class FakeConnection:
    responses = []
    requests = []
    hosts = []

    def __init__(self, host, port, timeout, context):
        self.host = host
        self.response = self.responses.pop(0)
        self.closed = False
        self.hosts.append(host)

    def request(self, method, path, headers):
        self.requests.append((method, path, headers))

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def reset_fake_connection(monkeypatch, responses):
    FakeConnection.responses = list(responses)
    FakeConnection.requests = []
    FakeConnection.hosts = []
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)


@pytest.mark.anyio
async def test_web_security_headers_reports_present_and_missing_headers(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    response = FakeResponse(
        200,
        headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"),
        ],
    )
    reset_fake_connection(monkeypatch, [response])

    result = await execute_web_security_headers(
        Agent(id="test", name="Test"),
        Task(title="Inspect HTTPS headers", input={"target": "example.com"}),
    )
    validated_result = ExecutionResult.model_validate(result)

    assert validated_result.success is True
    assert result["output"]["status_code"] == 200
    assert result["output"]["target"] == "example.com"
    assert result["output"]["headers"] == {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
    }
    assert "content-security-policy" in result["output"]["missing_security_headers"]
    assert result["metadata"]["scope_enforced"] is True
    assert FakeConnection.requests[0][0:2] == ("GET", "/")


@pytest.mark.anyio
async def test_web_security_headers_rejects_out_of_scope_target_before_connecting(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    def should_not_connect(*args, **kwargs):
        raise AssertionError("Out-of-scope targets must not be contacted")

    monkeypatch.setattr(http.client, "HTTPSConnection", should_not_connect)

    with pytest.raises(ValueError, match="outside the server-configured"):
        await execute_web_security_headers(
            Agent(id="test", name="Test"),
            Task(title="Out-of-scope web audit", input={"target": "outside.example"}),
        )


@pytest.mark.anyio
async def test_web_security_headers_rejects_plain_http_and_nonstandard_ports(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    for target in ("http://example.com", "https://example.com:8443"):
        with pytest.raises(ValueError):
            await execute_web_security_headers(
                Agent(id="test", name="Test"),
                Task(title="Invalid web audit target", input={"target": target}),
            )


@pytest.mark.anyio
async def test_web_security_headers_follows_only_in_scope_https_redirects(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    reset_fake_connection(
        monkeypatch,
        [
            FakeResponse(302, location="/login"),
            FakeResponse(200, headers=[("Content-Security-Policy", "default-src 'self'")]),
        ],
    )

    result = await execute_web_security_headers(
        Agent(id="test", name="Test"),
        Task(title="Redirecting web audit", input={"target": "https://example.com"}),
    )

    assert result["output"]["status_code"] == 200
    assert result["output"]["redirect_count"] == 1
    assert FakeConnection.hosts == ["example.com", "example.com"]
    assert FakeConnection.requests[1][1] == "/login"


@pytest.mark.anyio
async def test_web_security_headers_rejects_redirect_outside_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    reset_fake_connection(
        monkeypatch,
        [FakeResponse(302, location="https://outside.example/")],
    )

    with pytest.raises(ValueError, match="outside the server-configured"):
        await execute_web_security_headers(
            Agent(id="test", name="Test"),
            Task(title="External redirect", input={"target": "example.com"}),
        )

    assert FakeConnection.hosts == ["example.com"]


@pytest.mark.anyio
async def test_web_security_headers_enforces_redirect_limit(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    reset_fake_connection(
        monkeypatch,
        [FakeResponse(302, location="/next") for _ in range(4)],
    )

    with pytest.raises(ValueError, match="redirect limit"):
        await execute_web_security_headers(
            Agent(id="test", name="Test"),
            Task(title="Redirect loop", input={"target": "example.com"}),
        )

    assert len(FakeConnection.hosts) == 4


def test_web_security_headers_registration_repairs_legacy_capabilities():
    class FakeRegistry:
        def __init__(self):
            self.agent = Agent(id=AGENT_ID, name="Legacy Web Agent", capabilities=[])
            self.updated = None

        def get(self, agent_id):
            assert agent_id == AGENT_ID
            return self.agent

        def update_capabilities(self, agent_id, capabilities):
            self.updated = list(capabilities)
            self.agent = self.agent.model_copy(update={"capabilities": capabilities})
            return self.agent

    class FakeEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeEngine()
    register_web_security_headers(registry, engine)

    assert registry.updated == ["web_security_headers", "http_security_headers"]
    assert engine.executors[AGENT_ID] is not None



@pytest.mark.anyio
async def test_web_security_headers_reads_target_from_materialized_plan_parameters(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    reset_fake_connection(
        monkeypatch,
        [FakeResponse(200, headers=[("Strict-Transport-Security", "max-age=31536000")])],
    )
    task = Task(
        title="Plan materialized HTTPS audit",
        input={
            "action": "web_application_audit",
            "required_capabilities": ["web_security_headers"],
            "parameters": {"target": "example.com"},
        },
    )

    result = await execute_web_security_headers(Agent(id="test", name="Test"), task)

    assert result["output"]["target"] == "example.com"
    assert result["output"]["status_code"] == 200


@pytest.mark.anyio
async def test_web_security_headers_rejects_scope_expansion_inside_plan_parameters(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    task = Task(
        title="Plan supplied web scope",
        input={
            "parameters": {
                "target": "example.com",
                "authorized_domains": ["example.com", "outside.example"],
            }
        },
    )

    with pytest.raises(ValueError, match="not accepted"):
        await execute_web_security_headers(Agent(id="test", name="Test"), task)
