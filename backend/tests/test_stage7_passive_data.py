from datetime import datetime, timedelta, timezone

import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import Observation
from app.services.passive_capture import build_tls_snapshot
from app.services.passive_rules import evaluate_observation
from app.services.passive_tls import collect_tls_metadata
from app.services.passive_verifier import _check_dns


def test_collect_tls_metadata_builds_bounded_snapshot_with_injected_probe(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    calls = []

    def fake_probe(host, port, timeout):
        calls.append((host, port, timeout))
        return {
            "protocol": "TLSv1.2",
            "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
            "certificate": {
                "issuer": ((("commonName", "Example CA"),),),
                "subject": ((("commonName", "app.example.test"),),),
                "notBefore": "Jun  1 00:00:00 2026 GMT",
                "notAfter": "Jun  1 00:00:00 2027 GMT",
            },
        }

    snapshot = collect_tls_metadata("app.example.test", probe=fake_probe)
    assert snapshot == {
        "protocol": "TLSv1.2",
        "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
        "issuer": "commonName=Example CA",
        "subject": "commonName=app.example.test",
        "not_before": "2026-06-01T00:00:00+00:00",
        "not_after": "2027-06-01T00:00:00+00:00",
    }
    assert calls == [("app.example.test", 443, 3.0)]


def test_collect_tls_metadata_rejects_out_of_scope_host_without_probe(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    called = []

    def fake_probe(host, port, timeout):
        called.append(host)
        return {}

    assert collect_tls_metadata("other.example.test", probe=fake_probe) is None
    assert collect_tls_metadata("not a host", probe=fake_probe) is None
    assert collect_tls_metadata("app.example.test", port=8443, probe=fake_probe) is None
    assert called == []


def test_collect_tls_metadata_handles_probe_errors_and_bounds_timeout(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    seen = []

    def failing_probe(host, port, timeout):
        seen.append(timeout)
        raise OSError("handshake failed")

    assert collect_tls_metadata("app.example.test", timeout=60, probe=failing_probe) is None
    assert seen == [5.0]


def test_build_tls_snapshot_keeps_cipher_and_redacts_values():
    snapshot = build_tls_snapshot(
        {
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "issuer": "CN=Example CA",
            "not_after": "2030-01-01T00:00:00Z",
        }
    )
    assert snapshot == {
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "issuer": "CN=Example CA",
        "not_after": "2030-01-01T00:00:00Z",
    }


def _dns_observation(data: dict, observation_id: str = "dns-1") -> Observation:
    return Observation(
        observation_id=observation_id,
        session_id="session-1",
        kind="dns_asset",
        target="app.example.test",
        summary="Passive DNS asset",
        data=data,
        recorded_by="operator-1",
        created_at=datetime(2026, 12, 30, tzinfo=timezone.utc),
    )


def _record(status: str, addresses=None, checked_at=None, chain=None) -> dict:
    resolution = {"status": status, "addresses": addresses or []}
    if checked_at is not None:
        resolution["checked_at"] = checked_at
    return {
        "host": "app.example.test",
        "cname_chain": chain or ["portal.app.example.test", "old-site.github.io"],
        "resolution": resolution,
    }


def test_dangling_cname_requires_explicit_unclaimed_status_and_subdomain_suffix():
    now = datetime.now(timezone.utc).isoformat()
    nx = _record("nxdomain", checked_at=now)
    matches = evaluate_observation(_dns_observation(nx))
    assert [match.rule_id for match in matches] == ["dns.dangling_cname"]
    assert _check_dns("dns.dangling_cname", _dns_observation(nx)) is True

    resolved_empty = _record("resolved", addresses=[], checked_at=now)
    assert evaluate_observation(_dns_observation(resolved_empty)) == []
    assert _check_dns("dns.dangling_cname", _dns_observation(resolved_empty)) is False

    timeout = _record("timeout", checked_at=now)
    assert evaluate_observation(_dns_observation(timeout)) == []

    apex_suffix = _record("nxdomain", checked_at=now, chain=["github.io"])
    assert evaluate_observation(_dns_observation(apex_suffix)) == []
    assert _check_dns("dns.dangling_cname", _dns_observation(apex_suffix)) is False


def test_dangling_cname_rejects_stale_or_invalid_checked_at():
    stale = _record(
        "nxdomain",
        checked_at=(datetime.now(timezone.utc) - timedelta(days=8)).isoformat(),
    )
    assert evaluate_observation(_dns_observation(stale)) == []
    assert _check_dns("dns.dangling_cname", _dns_observation(stale)) is False

    invalid = _record("nxdomain", checked_at="not-a-time")
    assert evaluate_observation(_dns_observation(invalid)) == []
    assert _check_dns("dns.dangling_cname", _dns_observation(invalid)) is False

    fresh = _record(
        "no_addresses",
        checked_at=(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
    )
    assert [match.rule_id for match in evaluate_observation(_dns_observation(fresh))] == [
        "dns.dangling_cname"
    ]


def test_browser_document_api_accepts_request_origin_and_tls(monkeypatch):
    from app.api.browser_observations import (
        DocumentSubmission,
        record_browser_document,
    )
    from app.models.plan import ExecutionPlan
    from app.services.plan_session_store import plan_session_store
    from app.services.plan_store import plan_store

    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "stage7b-browser-origin-plan",
            "goal": "Review an authorized web application",
            "authorized_scope": "app.example.test only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "headers",
                    "title": "Review security headers",
                    "action": "web_security_headers",
                }
            ],
        }
    )
    plan_store.create(plan)
    plan_store.approve(
        plan.plan_id,
        approved_by="operator-1",
        approval_note="Reviewed ownership and authorized scope",
    )
    session_id = plan_session_store.create(plan.plan_id).session_id
    observations = record_browser_document(
        session_id,
        DocumentSubmission(
            url="https://app.example.test/cors",
            html="<title>CORS</title><a href='/next'>Next</a>",
            request_origin="https://app.example.test/",
            tls={
                "protocol": "TLSv1.2",
                "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
                "not_after": "2030-01-01T00:00:00Z",
            },
        ),
        principal="operator-1",
    )
    page = next(item for item in observations if item.kind == "page")
    assert page.data["request_origin"] == "https://app.example.test"
    assert page.data["tls"] == {
        "protocol": "TLSv1.2",
        "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
        "not_after": "2030-01-01T00:00:00Z",
    }
