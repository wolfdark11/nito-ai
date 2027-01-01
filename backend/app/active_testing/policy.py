"""Fail-closed policy gate for the Active Testing Engine."""

import ipaddress
import os
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

from app.active_testing.models import (
    ALLOWED_METHODS,
    CANARY_PARAMETER_CATEGORIES,
    OPEN_REDIRECT_CANARY,
    REFLECT_XSS_CANARY,
    ActiveTest,
)
from app.active_testing.store import ActiveTestStore, active_test_store
from app.core.scope import configured_scope_domains, normalize_domain
from app.services.browser_research import normalize_scoped_url


ACTIVE_TESTING_ENABLED_ENV = "NITO_ACTIVE_TESTING_ENABLED"
EMERGENCY_STOP_ENV = "NITO_ACTIVE_TESTING_EMERGENCY_STOP"
MAX_CONCURRENT_RUNS_ENV = "NITO_ACTIVE_TESTING_MAX_CONCURRENT_RUNS"
DNS_PINNING_ENV = "NITO_DNS_PINNING_ENABLED"
DEFAULT_MAX_CONCURRENT_RUNS = 1
ENCODED_AMBIGUITY = ("%2e", "%2f", "%5c", "%00")


class PolicyDeniedError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    reason: str


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def active_testing_enabled() -> bool:
    return _flag(ACTIVE_TESTING_ENABLED_ENV)


def dns_pinning_enabled() -> bool:
    """DNS pinning is on by default to close DNS-rebinding bypasses."""
    raw = os.environ.get(DNS_PINNING_ENV, "").strip().lower()
    if not raw:
        return True
    return raw in {"1", "true", "yes", "on"}


def emergency_stop_env_active() -> bool:
    return _flag(EMERGENCY_STOP_ENV)


def max_concurrent_runs() -> int:
    raw = os.environ.get(MAX_CONCURRENT_RUNS_ENV, "").strip()
    if not raw:
        return DEFAULT_MAX_CONCURRENT_RUNS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_CONCURRENT_RUNS
    return max(1, min(value, 2))


def is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or str(address) == "169.254.169.254"
    )


class ActiveTestingPolicyGate:
    """Server-side policy decisions for active test definitions and requests."""

    def __init__(
        self,
        store: ActiveTestStore | None = None,
        *,
        allowed_scope_provider: Callable[[], set[str]] = configured_scope_domains,
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.store = store or active_test_store
        self.allowed_scope_provider = allowed_scope_provider
        self.resolver = resolver

    def _audit(
        self,
        test_id: str | None,
        principal: str,
        decision: str,
        *,
        phase: str,
        reason: str,
        action: str = "authorization_decision",
        extra: dict | None = None,
    ) -> None:
        detail = {"phase": phase, "reason": reason, "decision": decision}
        if extra:
            detail.update(extra)
        self.store.add_audit(
            audit_id=str(uuid4()),
            test_id=test_id,
            action=action,
            principal=principal,
            decision=decision,
            detail=detail,
            created_at=datetime.now(timezone.utc),
        )

    def emergency_stop_active(self) -> bool:
        if emergency_stop_env_active():
            return True
        return (self.store.get_control("emergency_stop") or "").lower() in {
            "1",
            "true",
            "yes",
            "on",
            "active",
        }

    def engage_emergency_stop(self, principal: str) -> None:
        self.store.set_control(
            "emergency_stop",
            "active",
            principal,
            datetime.now(timezone.utc),
        )
        self._audit(
            None,
            principal,
            "allow",
            phase="emergency_stop",
            reason="emergency_stop_engaged",
            action="emergency_stop",
        )

    def clear_emergency_stop(self, principal: str) -> None:
        self.store.set_control(
            "emergency_stop",
            "inactive",
            principal,
            datetime.now(timezone.utc),
        )
        self._audit(
            None,
            principal,
            "allow",
            phase="emergency_stop",
            reason="emergency_stop_cleared",
            action="emergency_stop_cleared",
        )

    def _resolve_host(self, host: str) -> list[str]:
        if self.resolver is not None:
            return self.resolver(host)
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise PolicyDeniedError("destination_resolution_failed") from exc
        addresses: list[str] = []
        for info in infos:
            address = info[4][0]
            if isinstance(address, str) and address not in addresses:
                addresses.append(address)
        return addresses

    def _validate_target_url(
        self, target_url: str, allowed: set[str]
    ) -> str:
        parts = urlsplit(target_url)
        raw_path = parts.path or "/"
        lowered_path = raw_path.lower()
        if ".." in raw_path or any(token in lowered_path for token in ENCODED_AMBIGUITY):
            raise PolicyDeniedError("ambiguous_or_traversal_path")
        if parts.fragment:
            raise PolicyDeniedError("url_fragment_not_allowed")
        try:
            normalized, host = normalize_scoped_url(
                target_url, allowed_domains=allowed
            )
        except Exception as exc:
            raise PolicyDeniedError("target_out_of_scope") from exc
        if normalized != target_url.strip():
            raise PolicyDeniedError("target_url_not_canonical")
        return host

    def _check_destination(self, host: str) -> None:
        addresses = self._resolve_host(host)
        if not addresses:
            raise PolicyDeniedError("destination_resolution_empty")
        for address in addresses:
            if not is_public_address(address):
                raise PolicyDeniedError("destination_address_denied")

    def _check_common(self) -> str | None:
        if not active_testing_enabled():
            return "active_testing_disabled"
        if self.emergency_stop_active():
            return "emergency_stop_active"
        return None

    def evaluate_definition(
        self, test: ActiveTest, principal: str, *, phase: str = "definition"
    ) -> PolicyResult:
        reason = self._check_common()
        if reason is None and test.method not in ALLOWED_METHODS:
            reason = "method_not_allowed"
        if reason is None and test.request_limit < 1:
            reason = "request_budget_invalid"
        if reason is None and test.request_limit > 3:
            reason = "request_budget_exceeded"
        if reason is None and (test.timeout_seconds <= 0 or test.timeout_seconds > 15):
            reason = "timeout_limit_invalid"
        if reason is None and (
            test.max_response_bytes < 1024 or test.max_response_bytes > 65536
        ):
            reason = "response_size_limit_invalid"
        allowed: set[str] = set()
        if reason is None:
            try:
                allowed = self.allowed_scope_provider()
            except ValueError:
                reason = "scope_not_configured"
        host = ""
        if reason is None:
            try:
                host = self._validate_target_url(test.target_url, allowed)
            except PolicyDeniedError as exc:
                reason = exc.reason
        if reason is None and test.category in {
            "open_redirect",
            "reflected_xss_indicator",
        } and not test.parameter:
            reason = "approved_parameter_required"
        if reason is None and test.parameter:
            parts = urlsplit(test.target_url)
            query_names = {
                item.split("=", 1)[0]
                for item in parts.query.split("&")
                if item
            }
            if test.parameter in query_names:
                reason = "parameter_already_present"
        if reason is None and dns_pinning_enabled():
            try:
                self._check_destination(host)
            except PolicyDeniedError as exc:
                reason = exc.reason
        decision = "allow" if reason is None else "deny"
        self._audit(
            test.test_id,
            principal,
            decision,
            phase=phase,
            reason=reason or "definition_allowed",
            extra={
                "category": test.category,
                "target_url": test.target_url,
                "plan_digest": test.plan_digest,
                "request_limit": test.request_limit,
                "method": test.method,
            },
        )
        if reason is not None:
            raise PolicyDeniedError(reason)
        return PolicyResult(allowed=True, reason="definition_allowed")

    def evaluate_request(self, test: ActiveTest, principal: str) -> PolicyResult:
        reason = self._check_common()
        if reason is None:
            try:
                self.evaluate_definition(test, principal, phase="request")
                reason = None
            except PolicyDeniedError as exc:
                reason = exc.reason
        if reason is not None:
            raise PolicyDeniedError(reason)
        return PolicyResult(allowed=True, reason="request_allowed")

    def evaluate_request_url(
        self, test: ActiveTest, request_url: str, principal: str
    ) -> str:
        """Allow only the approved target URL or its fixed canary parameter URL."""
        reason = self._check_common()
        if reason is not None:
            self._audit(test.test_id, principal, "deny", phase="request_url", reason=reason)
            raise PolicyDeniedError(reason)
        expected_canary = (
            OPEN_REDIRECT_CANARY
            if test.category == "open_redirect"
            else REFLECT_XSS_CANARY
        )
        allowed_urls = {test.target_url}
        if test.category in CANARY_PARAMETER_CATEGORIES and test.parameter:
            from app.active_testing.executor import add_query_parameter

            allowed_urls.add(
                add_query_parameter(test.target_url, test.parameter, expected_canary)
            )
            allowed_urls.add(
                add_query_parameter(test.target_url, test.parameter, expected_canary)
            )
        if request_url not in allowed_urls:
            self._audit(
                test.test_id,
                principal,
                "deny",
                phase="request_url",
                reason="request_url_not_approved",
                extra={"request_url": request_url},
            )
            raise PolicyDeniedError("request_url_not_approved")
        try:
            allowed = self.allowed_scope_provider()
            normalized, host = normalize_scoped_url(request_url, allowed_domains=allowed)
        except Exception:
            self._audit(test.test_id, principal, "deny", phase="request_url", reason="request_out_of_scope")
            raise PolicyDeniedError("request_out_of_scope")
        if dns_pinning_enabled():
            self._check_destination(host)
        self._audit(
            test.test_id,
            principal,
            "allow",
            phase="request_url",
            reason="approved_request_url",
            extra={"host": host},
        )
        return normalized

    def validate_redirect(
        self, test: ActiveTest, location: str | None, principal: str
    ) -> str | None:
        if not location or not location.strip():
            return None
        redirect_target = urljoin(test.target_url, location.strip())
        try:
            allowed = self.allowed_scope_provider()
            normalized, host = normalize_scoped_url(
                redirect_target, allowed_domains=allowed
            )
        except Exception:
            self._audit(
                test.test_id,
                principal,
                "deny",
                phase="redirect",
                reason="redirect_out_of_scope",
                action="scope_violation",
                extra={"location_host": urlsplit(redirect_target).hostname or ""},
            )
            raise PolicyDeniedError("redirect_out_of_scope")
        if dns_pinning_enabled():
            try:
                self._check_destination(host)
            except PolicyDeniedError:
                self._audit(
                    test.test_id,
                    principal,
                    "deny",
                    phase="redirect",
                    reason="redirect_destination_denied",
                    action="scope_violation",
                    extra={"location_host": host},
                )
                raise
        self._audit(
            test.test_id,
            principal,
            "allow",
            phase="redirect",
            reason="redirect_in_scope",
            extra={"location_host": host},
        )
        return normalized
