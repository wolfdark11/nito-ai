import http.client

import pytest

from app.agents import web_security_headers as agent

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

    def __init__(self, host, pinned_ip, port, timeout, context):
        self.host = host
        self.pinned_ip = pinned_ip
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
    monkeypatch.setattr(agent, "_PinnedHTTPSConnection", FakeConnection)
    monkeypatch.setattr(agent, "_resolve_public_ip", lambda host: "93.184.216.34")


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



def _dns_record(address):
    return (
        agent.socket.AF_INET6 if ":" in address else agent.socket.AF_INET,
        agent.socket.SOCK_STREAM,
        agent.socket.IPPROTO_TCP,
        "",
        (address, 443, 0, 0) if ":" in address else (address, 443),
    )


def test_resolve_public_ip_returns_public_address(monkeypatch):
    monkeypatch.setattr(
        agent.socket,
        "getaddrinfo",
        lambda host, port, type: [_dns_record("93.184.216.34")],
    )

    assert agent._resolve_public_ip("allowed.example") == "93.184.216.34"


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["10.0.0.8"],
        ["169.254.10.20"],
        ["::1"],
        ["fc00::1"],
        ["93.184.216.34", "192.168.1.10"],
    ],
)
def test_resolve_public_ip_rejects_non_public_answers(monkeypatch, addresses):
    monkeypatch.setattr(
        agent.socket,
        "getaddrinfo",
        lambda host, port, type: [_dns_record(value) for value in addresses],
    )

    with pytest.raises(ValueError, match="non-public"):
        agent._resolve_public_ip("allowed.example")


def test_resolve_public_ip_rejects_empty_dns_answer(monkeypatch):
    monkeypatch.setattr(
        agent.socket,
        "getaddrinfo",
        lambda host, port, type: [],
    )

    with pytest.raises(ValueError, match="did not resolve"):
        agent._resolve_public_ip("allowed.example")


def test_inspection_pins_each_redirect_destination(monkeypatch):
    resolved = {
        "first.example": "93.184.216.34",
        "second.example": "1.1.1.1",
    }
    monkeypatch.setattr(agent, "_resolve_public_ip", lambda host: resolved[host])

    class RedirectResponse:
        def __init__(self, status, location=None):
            self.status = status
            self.location = location

        def getheaders(self):
            return [("X-Content-Type-Options", "nosniff")]

        def getheader(self, name):
            return self.location if name.casefold() == "location" else None

        def close(self):
            pass

    connections = []

    class RedirectConnection:
        def __init__(self, host, pinned_ip, **kwargs):
            self.host = host
            self.pinned_ip = pinned_ip
            self.response = (
                RedirectResponse(302, "https://second.example/next")
                if host == "first.example"
                else RedirectResponse(200)
            )
            connections.append(self)

        def request(self, method, path, headers):
            assert method == "GET"

        def getresponse(self):
            return self.response

        def close(self):
            pass

    monkeypatch.setattr(agent, "_PinnedHTTPSConnection", RedirectConnection)
    monkeypatch.setattr(agent.ssl, "create_default_context", lambda: object())

    result = agent._inspect_https_target(
        "https://first.example/",
        "/",
        {"first.example", "second.example"},
    )

    assert [(item.host, item.pinned_ip) for item in connections] == [
        ("first.example", "93.184.216.34"),
        ("second.example", "1.1.1.1"),
    ]
    assert result["final_host"] == "second.example"
    assert result["redirect_count"] == 1


def test_pinned_connection_uses_ip_for_socket_and_hostname_for_tls(monkeypatch):
    calls = {}

    class FakeSocket:
        def close(self):
            calls["raw_closed"] = True

    class FakeTLSContext:
        def wrap_socket(self, raw_socket, *, server_hostname):
            calls["raw_socket"] = raw_socket
            calls["server_hostname"] = server_hostname
            return "tls-socket"

    raw_socket = FakeSocket()

    def fake_create_connection(address, timeout, source_address):
        calls["address"] = address
        calls["timeout"] = timeout
        calls["source_address"] = source_address
        return raw_socket

    monkeypatch.setattr(agent.socket, "create_connection", fake_create_connection)

    connection = agent._PinnedHTTPSConnection(
        "allowed.example",
        "93.184.216.34",
        port=443,
        timeout=8,
        context=FakeTLSContext(),
    )
    connection.connect()

    assert calls["address"] == ("93.184.216.34", 443)
    assert calls["server_hostname"] == "allowed.example"
    assert connection.sock == "tls-socket"



def test_https_inspector_collects_bounded_application_metadata_without_reading_body(
    monkeypatch,
):
    cookies = [
        ("Set-Cookie", f"cookie{index}=private-value-{index}; Secure; HttpOnly")
        for index in range(21)
    ]
    response = FakeResponse(
        200,
        headers=[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Server", "private-server-version"),
            ("X-Powered-By", "private-framework-version"),
            ("Content-Security-Policy", "default-src 'self'"),
            *cookies,
        ],
    )
    reset_fake_connection(monkeypatch, [response])

    result = agent._inspect_https_target(
        "https://example.com/",
        "/",
        {"example.com"},
        include_application_headers=True,
    )

    assert result["headers"]["access-control-allow-origin"] == "*"
    assert result["headers"]["access-control-allow-credentials"] == "true"
    assert result["headers"]["server"] == "private-server-version"
    assert result["headers"]["x-powered-by"] == "private-framework-version"
    assert len(result["set_cookie_headers"]) == 20
    assert result["cookie_headers_truncated"] is True
    assert result["cookie_values_truncated"] is False
    assert result["truncated_headers"] == []
    assert response.closed is True



def test_https_inspector_marks_truncated_cookie_values(monkeypatch):
    response = FakeResponse(
        200,
        headers=[
            ("Set-Cookie", "session=" + ("x" * 3000) + "; Secure; HttpOnly")
        ],
    )
    reset_fake_connection(monkeypatch, [response])

    result = agent._inspect_https_target(
        "https://example.com/",
        "/",
        {"example.com"},
        include_application_headers=True,
    )

    assert result["cookie_values_truncated"] is True
    assert len(result["set_cookie_headers"][0]) == 2048



def test_https_inspector_marks_truncated_selected_header_values(monkeypatch):
    response = FakeResponse(
        200,
        headers=[
            ("Content-Security-Policy", "default-src 'self'; " + ("x" * 1200))
        ],
    )
    reset_fake_connection(monkeypatch, [response])

    result = agent._inspect_https_target(
        "https://example.com/",
        "/",
        {"example.com"},
        include_application_headers=True,
    )

    assert result["truncated_headers"] == ["content-security-policy"]
    assert len(result["headers"]["content-security-policy"]) == 1024
