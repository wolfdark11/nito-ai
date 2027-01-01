"""Controlled HTTP observation executor for approved active tests.

The executor has no shell, no arbitrary payloads, no redirect following, no
unrestricted network access and no browser actions. Every request passes
through the policy gate immediately before dispatch.
"""

import hashlib
import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from app.active_testing.models import (
    CANARY_PARAMETER_CATEGORIES,
    OPEN_REDIRECT_CANARY,
    REFLECT_XSS_CANARY,
    ActiveTest,
)
from app.active_testing.policy import ActiveTestingPolicyGate, PolicyDeniedError
from app.active_testing.store import ActiveTestStore, active_test_store
from app.ai.privacy import redact_sensitive_text
from app.models.investigation import EvidenceCreate, ObservationCreate
from app.services.investigation_memory import InvestigationMemory, investigation_memory


USER_AGENT = "NITO-ActiveTesting/1.0"
SENSITIVE_HEADER_PATTERN = re.compile(
    r"(?i)(?:authorization|cookie|secret|token|api[_-]?key|password|passwd|credential|authenticate)"
)
MAX_EXCERPT_CHARS = 4000


class ActiveTestExecutionError(RuntimeError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ActiveTestCancelled(RuntimeError):
    pass


class ActiveTestBudgetExceeded(RuntimeError):
    pass


@dataclass(frozen=True)
class RawHttpResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes


Transport = Callable[[str, str, dict[str, str], float, int], RawHttpResponse]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _LimitedReader:
    def __init__(self, response, limit: int) -> None:
        self._response = response
        self._limit = limit

    def read(self) -> bytes:
        return self._response.read(self._limit)


def default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int,
) -> RawHttpResponse:
    """Send one bounded HTTP request without redirects or cookies."""
    request = urllib.request.Request(
        url, method=method, headers=headers, data=None
    )
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes + 1)[:max_bytes]
            response_headers = {
                str(key).lower(): str(value)
                for key, value in response.headers.items()
            }
            return RawHttpResponse(
                status_code=int(response.status),
                headers=response_headers,
                body=body,
            )
    except urllib.error.HTTPError as exc:
        body = exc.read(max_bytes + 1)[:max_bytes] if exc.fp is not None else b""
        response_headers = {
            str(key).lower(): str(value)
            for key, value in (exc.headers or {}).items()
        }
        return RawHttpResponse(
            status_code=int(exc.code),
            headers=response_headers,
            body=body,
        )
    except TimeoutError as exc:
        raise ActiveTestExecutionError("request_timeout") from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError) or "timed out" in str(exc.reason).lower():
            raise ActiveTestExecutionError("request_timeout") from exc
        raise ActiveTestExecutionError("request_failed") from exc


def _sanitize_set_cookie(value: str) -> str:
    parts = [part.strip() for part in value.split(";") if part.strip()]
    if not parts:
        return "[REDACTED]"
    first = parts[0]
    name = first.split("=", 1)[0].strip() or "cookie"
    attributes = "; ".join(
        part for part in parts[1:] if not re.search(r"=\s*[^;]{20,}", part)
    )
    sanitized = f"{name}=[REDACTED]"
    if attributes:
        sanitized = f"{sanitized}; {attributes}"
    return redact_sensitive_text(sanitized)


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    sanitized: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        name = str(raw_name).strip().lower()[:100]
        value = str(raw_value)
        if name == "set-cookie":
            sanitized[name] = _sanitize_set_cookie(value)[:500]
        elif SENSITIVE_HEADER_PATTERN.search(name):
            sanitized[name] = "[REDACTED]"
        else:
            sanitized[name] = redact_sensitive_text(value)[:1000]
    return sanitized


def sanitize_excerpt(body: bytes, max_bytes: int) -> str:
    bounded = body[:max_bytes]
    text = bounded.decode("utf-8", errors="replace")
    return redact_sensitive_text(text)[:MAX_EXCERPT_CHARS]


def add_query_parameter(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, val) for key, val in query if key != name]
    query.append((name, value))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", urlencode(query), "")
    )


class ControlledHttpExecutor:
    def __init__(
        self,
        *,
        store: ActiveTestStore | None = None,
        memory: InvestigationMemory | None = None,
        policy: ActiveTestingPolicyGate | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.store = store or active_test_store
        self.memory = memory or investigation_memory
        self.policy = policy or ActiveTestingPolicyGate(store=self.store)
        self.transport = transport or default_transport

    def build_requests(self, test: ActiveTest) -> list[tuple[str, str]]:
        """Return the bounded list of approved request targets and methods."""
        requests = [(test.target_url, test.method)]
        if (
            test.category in CANARY_PARAMETER_CATEGORIES
            and test.parameter
            and test.request_limit >= 2
        ):
            canary = (
                OPEN_REDIRECT_CANARY
                if test.category == "open_redirect"
                else REFLECT_XSS_CANARY
            )
            requests.append(
                (add_query_parameter(test.target_url, test.parameter, canary), "GET")
            )
        return requests

    def _send_with_timeout(
        self, method: str, url: str, headers: dict[str, str], timeout: float, max_bytes: int
    ) -> RawHttpResponse:
        if self.transport is not default_transport:
            # Injected transports are used with bounded timeout enforcement too.
            executor = ThreadPoolExecutor(max_workers=1)
            future = executor.submit(
                self.transport, method, url, headers, timeout, max_bytes
            )
            try:
                return future.result(timeout=timeout)
            except FutureTimeout as exc:
                future.cancel()
                executor.shutdown(wait=False, cancel_futures=True)
                raise ActiveTestExecutionError("request_timeout") from exc
            except ActiveTestExecutionError:
                executor.shutdown(wait=False, cancel_futures=True)
                raise
            except TimeoutError as exc:
                executor.shutdown(wait=False, cancel_futures=True)
                raise ActiveTestExecutionError("request_timeout") from exc
            except Exception as exc:
                executor.shutdown(wait=False, cancel_futures=True)
                raise ActiveTestExecutionError("request_failed") from exc
            finally:
                if future.done():
                    executor.shutdown(wait=False)
        try:
            return self.transport(method, url, headers, timeout, max_bytes)
        except ActiveTestExecutionError:
            raise
        except TimeoutError as exc:
            raise ActiveTestExecutionError("request_timeout") from exc
        except Exception as exc:
            raise ActiveTestExecutionError("request_failed") from exc

    def execute(self, test: ActiveTest, run_id: str, principal: str) -> list[dict]:
        """Execute one approved plan with policy, budget and cancellation checks."""
        requests = self.build_requests(test)
        if len(requests) > test.request_limit:
            raise ActiveTestBudgetExceeded("request_budget_exceeded")
        outcomes: list[dict] = []
        for request_url, method in requests:
            fresh = self.store.get_test(test.test_id)
            if fresh is None:
                raise ActiveTestCancelled("test_missing")
            if fresh.status != "running":
                raise ActiveTestCancelled(f"test_status_{fresh.status}")
            try:
                self.policy.evaluate_request(fresh, principal)
                self.policy.evaluate_definition(fresh, principal, phase="request")
                self.policy.evaluate_request_url(fresh, request_url, principal)
            except PolicyDeniedError as exc:
                raise ActiveTestExecutionError(str(exc)) from exc
            current_requests = [
                item
                for item in self.store.list_requests(test.test_id)
                if item.run_id == run_id
            ]
            if len(current_requests) >= test.request_limit:
                raise ActiveTestBudgetExceeded("request_budget_exceeded")

            request_id = str(uuid4())
            headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/json;q=0.9,*/*;q=0.1"}
            response = self._send_with_timeout(
                method,
                request_url,
                headers,
                float(test.timeout_seconds),
                int(test.max_response_bytes),
            )
            fresh = self.store.get_test(test.test_id)
            if fresh is None or fresh.status != "running":
                raise ActiveTestCancelled(
                    f"cancelled_during_request:{fresh.status if fresh else 'missing'}"
                )
            body = response.body[: test.max_response_bytes]
            sanitized_headers = sanitize_headers(response.headers)
            excerpt = sanitize_excerpt(body, test.max_response_bytes)
            response_sha256 = hashlib.sha256(body).hexdigest()
            outcome = "response_received"
            scope_blocked = False
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location") or response.headers.get("Location")
                try:
                    self.policy.validate_redirect(fresh, location, principal)
                    outcome = "redirect_observed"
                except PolicyDeniedError:
                    outcome = "blocked_scope_redirect"
                    scope_blocked = True
            created_at = datetime.now(timezone.utc)
            host = urlsplit(request_url).hostname or ""
            try:
                observation = self.memory.add_observation(
                    test.session_id,
                    ObservationCreate(
                        kind="page",
                        target=host,
                        summary=f"Active test {test.category} request to {request_url}"[:500],
                        data={
                            "source": "active_testing",
                            "test_id": test.test_id,
                            "run_id": run_id,
                            "request_id": request_id,
                            "plan_digest": test.plan_digest,
                            "category": test.category,
                            "url": request_url,
                            "method": method,
                            "status_code": response.status_code,
                            "response_headers": sanitized_headers,
                            "response_excerpt": excerpt,
                            "response_sha256": response_sha256,
                            "outcome": outcome,
                        },
                    ),
                    recorded_by=principal,
                )
                observation_id = observation.observation_id
                evidence = self.memory.add_evidence(
                    test.hypothesis_id,
                    EvidenceCreate(
                        observation_id=observation_id,
                        kind="http_response",
                        stance="context",
                        provenance="observed",
                        summary=(
                            f"Active {test.category} request returned HTTP "
                            f"{response.status_code} ({outcome})"
                        )[:500],
                        content={
                            "source": "active_testing",
                            "test_id": test.test_id,
                            "run_id": run_id,
                            "request_id": request_id,
                            "plan_digest": test.plan_digest,
                            "module_id": test.category,
                            "outcome": outcome,
                        },
                    ),
                    recorded_by=principal,
                )
                evidence_id = evidence.evidence_id
            except Exception as exc:
                raise ActiveTestExecutionError(f"observation_failed:{type(exc).__name__}") from exc
            record = self.store.add_request(
                request_id=request_id,
                run_id=run_id,
                test_id=test.test_id,
                target_url=request_url,
                method=method,
                category=test.category,
                status_code=response.status_code,
                response_headers=sanitized_headers,
                response_sha256=response_sha256,
                response_bytes=len(body),
                response_excerpt=excerpt,
                observation_id=observation_id,
                outcome=outcome,
                created_at=created_at,
            )
            outcomes.append(
                {
                    "request": record,
                    "evidence_id": evidence_id,
                    "scope_blocked": scope_blocked,
                    "response": {
                        "status_code": response.status_code,
                        "headers": sanitized_headers,
                        "excerpt": excerpt,
                        "body_sha256": response_sha256,
                    },
                }
            )
            if scope_blocked:
                break
        return outcomes
