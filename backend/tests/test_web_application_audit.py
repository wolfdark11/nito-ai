import pytest

from app.agents.registry import Agent
from app.agents import web_application_audit as audit
from app.core.scope import SCOPE_ENV_VAR
from app.models.task import Task


def test_response_analysis_flags_weak_csp_hsts_cors_cookies_and_disclosure():
    result = {
        "headers": {
            "strict-transport-security": "max-age=60",
            "content-security-policy": (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
            ),
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
            "server": "nginx/1.2",
            "x-powered-by": "PHP",
        },
        "set_cookie_headers": [
            "session=secret-session-value; Path=/; HttpOnly; SameSite=Lax",
            "preferences=private-value; Secure; HttpOnly",
            "complete=private-value; Secure; HttpOnly; SameSite=Strict",
        ],
    }

    findings, cookie_count = audit._analyze_response(result)
    titles = [item["title"] for item in findings]

    assert cookie_count == 3
    assert len(findings) == 7
    assert "HSTS max-age is missing or shorter than the baseline" in titles
    assert "Content Security Policy permits unsafe script evaluation" in titles
    assert "Content Security Policy permits inline scripts" in titles
    assert "Cookie is missing security attributes" in titles
    assert "CORS allows every origin" in titles
    assert "Web server technology headers are exposed" in titles
    assert all("secret-session-value" not in str(item) for item in findings)
    assert all("private-value" not in str(item) for item in findings)


def test_response_analysis_respects_script_src_override_and_secure_cookie():
    result = {
        "headers": {
            "content-security-policy": "default-src *; script-src 'self'",
        },
        "set_cookie_headers": [
            "session=private-value; Secure; HttpOnly; SameSite=Lax",
        ],
    }

    findings, cookie_count = audit._analyze_response(result)

    assert cookie_count == 1
    assert findings == []


@pytest.mark.anyio
async def test_web_application_audit_uses_server_scope_and_does_not_return_cookie_values(
    monkeypatch,
):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    captured = {}

    def fake_inspect(target_url, request_path, allowed_domains, *, include_application_headers):
        captured.update(
            target_url=target_url,
            request_path=request_path,
            allowed_domains=allowed_domains,
            include_application_headers=include_application_headers,
        )
        return {
            "status_code": 200,
            "final_host": "example.com",
            "redirect_count": 0,
            "headers": {
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "access-control-allow-origin": "https://trusted.example",
                "server": "private-server-version",
            },
            "missing_security_headers": ["x-frame-options"],
            "set_cookie_headers": [
                "session=do-not-persist-this; Secure; HttpOnly; SameSite=Lax"
            ],
            "cookie_headers_truncated": False,
            "cookie_values_truncated": False,
        }

    monkeypatch.setattr(audit, "_inspect_https_target", fake_inspect)
    result = await audit.execute_web_application_audit(
        Agent(id=audit.AGENT_ID, name="Web Application Audit"),
        Task(
            title="Review application response",
            input={
                "action": "web_application_audit",
                "parameters": {"target": "example.com"},
            },
        ),
    )

    assert captured == {
        "target_url": "https://example.com/",
        "request_path": "/",
        "allowed_domains": {"example.com"},
        "include_application_headers": True,
    }
    assert result["output"]["target"] == "example.com"
    assert result["output"]["cookie_count"] == 1
    assert result["output"]["cookie_inspection_limited"] is False
    assert result["output"]["missing_security_headers"] == ["x-frame-options"]
    assert "server" not in result["output"]["headers"]
    assert "set_cookie_headers" not in result["output"]
    assert "do-not-persist-this" not in str(result)
    assert result["metadata"]["response_body_read"] is False
    assert result["metadata"]["cookie_values_persisted"] is False


@pytest.mark.anyio
async def test_web_application_audit_rejects_out_of_scope_target_before_request(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    def should_not_inspect(*args, **kwargs):
        raise AssertionError("Out-of-scope targets must not be contacted")

    monkeypatch.setattr(audit, "_inspect_https_target", should_not_inspect)

    with pytest.raises(ValueError, match="outside the server-configured"):
        await audit.execute_web_application_audit(
            Agent(id=audit.AGENT_ID, name="Web Application Audit"),
            Task(
                title="Reject out-of-scope target",
                input={"parameters": {"target": "outside.example"}},
            ),
        )


@pytest.mark.anyio
async def test_web_application_audit_rejects_task_supplied_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    with pytest.raises(ValueError, match="not accepted"):
        await audit.execute_web_application_audit(
            Agent(id=audit.AGENT_ID, name="Web Application Audit"),
            Task(
                title="Reject task-supplied scope",
                input={
                    "parameters": {
                        "target": "example.com",
                        "authorized_domains": ["example.com", "outside.example"],
                    }
                },
            ),
        )


def test_web_application_audit_registration_is_repeatable():
    class FakeRegistry:
        def __init__(self):
            self.agent = None
            self.updates = []

        def get(self, agent_id):
            assert agent_id == audit.AGENT_ID
            return self.agent

        def register(self, agent):
            self.agent = agent

        def update_capabilities(self, agent_id, capabilities):
            self.updates.append((agent_id, list(capabilities)))
            self.agent = self.agent.model_copy(
                update={"capabilities": list(capabilities)}
            )

    class FakeEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeEngine()
    audit.register_web_application_audit(registry, engine)
    audit.register_web_application_audit(registry, engine)

    assert registry.agent.id == audit.AGENT_ID
    assert registry.agent.capabilities == audit.AGENT_CAPABILITIES
    assert engine.executors[audit.AGENT_ID] is audit.execute_web_application_audit
    assert registry.updates == []



def test_response_analysis_reports_bounded_cookie_inspection():
    findings, cookie_count = audit._analyze_response(
        {
            "headers": {},
            "set_cookie_headers": [],
            "cookie_values_truncated": True,
        }
    )

    assert cookie_count == 0
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert "inspection limit" in findings[0]["title"]
    assert "individual values were capped at 2048 characters" in findings[0]["description"]



def test_csp_nonce_or_hash_suppresses_unsafe_inline_warning():
    import base64

    nonce = base64.urlsafe_b64encode(b"0123456789abcdef").decode().rstrip("=")
    findings = audit._analyze_csp(
        f"default-src *; script-src 'self' 'unsafe-inline' 'nonce-{nonce}'"
    )

    assert findings == []



def test_response_analysis_reports_truncated_header_inspection():
    findings, cookie_count = audit._analyze_response(
        {
            "headers": {},
            "truncated_headers": ["content-security-policy"],
        }
    )

    assert cookie_count == 0
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert "inspection was truncated" in findings[0]["title"]


def test_csp_script_src_elem_overrides_script_src_for_script_elements():
    findings = audit._analyze_csp(
        "default-src 'self'; script-src 'self'; script-src-elem *"
    )

    assert len(findings) == 1
    assert findings[0]["title"] == (
        "Content Security Policy allows scripts from any source"
    )


def test_csp_script_src_elem_overrides_inline_script_policy():
    findings = audit._analyze_csp(
        "script-src 'unsafe-inline'; script-src-elem 'self'"
    )

    assert findings == []


def test_csp_unsafe_eval_remains_controlled_by_script_src():
    findings = audit._analyze_csp(
        "script-src 'unsafe-eval'; script-src-elem 'self'"
    )

    assert [item["title"] for item in findings] == [
        "Content Security Policy permits unsafe script evaluation"
    ]


def test_csp_duplicate_directive_uses_first_occurrence():
    findings = audit._analyze_csp(
        "script-src 'self'; script-src *"
    )

    assert findings == []

@pytest.mark.parametrize(
    "source",
    ["'nonce-'", "'nonce-not valid'", "'sha256-???'"],
)
def test_invalid_csp_nonce_or_hash_does_not_suppress_unsafe_inline_warning(source):
    findings = audit._analyze_csp(f"script-src 'unsafe-inline' {source}")

    assert [item["title"] for item in findings] == [
        "Content Security Policy permits inline scripts"
    ]




def test_csp_nonce_and_hash_sources_require_valid_base64_and_digest_lengths():
    import base64

    valid_nonce = base64.urlsafe_b64encode(b"0123456789abcdef").decode().rstrip("=")
    valid_sha256 = base64.b64encode(b"x" * 32).decode()
    assert audit._is_valid_csp_nonce_or_hash_source(f"'nonce-{valid_nonce}'")
    assert audit._is_valid_csp_nonce_or_hash_source(f"'sha256-{valid_sha256}'")
    assert not audit._is_valid_csp_nonce_or_hash_source("'sha256-a'")
    assert not audit._is_valid_csp_nonce_or_hash_source("'sha384-YWJj'")
    assert not audit._is_valid_csp_nonce_or_hash_source("'nonce-a==='")
    assert not audit._is_valid_csp_nonce_or_hash_source("'nonce-abcde'")



def test_csp_nonce_and_hash_source_prefixes_are_case_sensitive():
    import base64

    digest = base64.b64encode(b"x" * 32).decode()
    for source in (f"'NONCE-{digest}'", f"'SHA256-{digest}'"):
        findings = audit._analyze_csp(f"script-src 'unsafe-inline' {source}")
        assert [item["title"] for item in findings] == [
            "Content Security Policy permits inline scripts"
        ]



def test_short_csp_nonce_does_not_suppress_unsafe_inline_warning():
    import base64

    nonce = base64.urlsafe_b64encode(b"short123").decode().rstrip("=")
    findings = audit._analyze_csp(
        f"script-src 'unsafe-inline' 'nonce-{nonce}'"
    )

    assert [item["title"] for item in findings] == [
        "Content Security Policy permits inline scripts"
    ]



def test_valid_csp_hash_source_suppresses_unsafe_inline_warning():
    import base64

    digest = base64.b64encode(b"x" * 32).decode()
    findings = audit._analyze_csp(
        f"script-src 'unsafe-inline' 'sha256-{digest}'"
    )

    assert findings == []
