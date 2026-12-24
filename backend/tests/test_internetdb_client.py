import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.services import internetdb_client, shodan_client


@pytest.mark.anyio
async def test_internetdb_enriches_only_allowlisted_hostnames_and_bounds_ip_lookups(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    calls = []

    def fake_lookup(ip):
        calls.append(ip)
        return {
            "ip": ip,
            "ports": [80, 443, 70000, "22"],
            "cpes": ["cpe:/a:vendor:product"],
            "hostnames": ["api.example.com", "outside.test"],
            "tags": ["cdn"],
            "vulns": ["CVE-2024-1234"],
        }

    monkeypatch.setattr(internetdb_client, "_lookup_sync", fake_lookup)
    result = await internetdb_client.search_internetdb_for_domain(
        "example.com",
        ["203.0.113.10", "203.0.113.10", "invalid", "2001:db8::1"],
    )

    assert set(calls) == {"203.0.113.10", "2001:db8::1"}
    assert result["source"] == "shodan_internetdb"
    assert result["subdomains"] == ["api.example.com"]
    assert len(result["services"]) == 4
    assert {item["port"] for item in result["services"]} == {80, 443}
    assert result["ip_observations"][0]["vulnerabilities"] == ["CVE-2024-1234"]
    assert result["ip_observations"][0]["vulnerability_verification"].startswith(
        "InternetDB may include"
    )
    assert all(
        hostname.endswith(".example.com")
        for item in result["services"]
        for hostname in item["hostnames"]
    )
    assert result["collection_limits"]["active_scanning_performed"] is False


@pytest.mark.anyio
async def test_internetdb_rejects_targets_outside_server_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    def unexpected_lookup(ip):
        raise AssertionError("InternetDB must not be queried outside configured scope")

    monkeypatch.setattr(internetdb_client, "_lookup_sync", unexpected_lookup)
    with pytest.raises(ValueError, match="outside"):
        await internetdb_client.search_internetdb_for_domain(
            "outside.test", ["203.0.113.10"]
        )


@pytest.mark.anyio
async def test_shodan_client_uses_internetdb_only_when_explicitly_enabled(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.delenv(shodan_client.SHODAN_API_KEY_ENV, raising=False)
    monkeypatch.setenv(shodan_client.SHODAN_INTERNETDB_ENABLED_ENV, "true")

    async def fake_internetdb(target, addresses):
        return {
            "configured": True,
            "source": "shodan_internetdb",
            "queried_ip_count": len(addresses or []),
            "subdomains": [],
            "services": [],
            "technologies": [],
            "cloud_provider_hints": [],
        }

    monkeypatch.setattr(
        "app.services.internetdb_client.search_internetdb_for_domain",
        fake_internetdb,
    )
    result = await shodan_client.search_shodan_for_domain(
        "example.com", ["203.0.113.10"]
    )

    assert result["configured"] is True
    assert result["source"] == "shodan_internetdb"
    assert result["queried_ip_count"] == 1


@pytest.mark.anyio
async def test_shodan_client_keeps_internetdb_disabled_by_default(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.delenv(shodan_client.SHODAN_API_KEY_ENV, raising=False)
    monkeypatch.delenv(shodan_client.SHODAN_INTERNETDB_ENABLED_ENV, raising=False)

    result = await shodan_client.search_shodan_for_domain("example.com")

    assert result["configured"] is False
    assert "not enabled" in result["message"]



@pytest.mark.anyio
async def test_internetdb_discards_response_for_a_different_ip(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")

    monkeypatch.setattr(
        internetdb_client,
        "_lookup_sync",
        lambda requested_ip: {
            "ip": "203.0.113.99",
            "ports": [443],
            "hostnames": ["api.example.com"],
        },
    )
    result = await internetdb_client.search_internetdb_for_domain(
        "example.com", ["203.0.113.10"]
    )

    assert result["services"] == []
    assert result["ip_observations"] == []
    assert result["lookup_errors"] == 1



@pytest.mark.anyio
async def test_shodan_api_failure_falls_back_when_internetdb_is_enabled(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setenv(shodan_client.SHODAN_API_KEY_ENV, "free-account-key")
    monkeypatch.setenv(shodan_client.SHODAN_INTERNETDB_ENABLED_ENV, "true")

    def fail_shodan(target, api_key):
        raise PermissionError("membership required")

    async def fake_internetdb(target, addresses):
        return {
            "configured": True,
            "source": "shodan_internetdb",
            "subdomains": [],
            "services": [],
            "technologies": [],
            "cloud_provider_hints": [],
        }

    monkeypatch.setattr(shodan_client, "_search_sync", fail_shodan)
    monkeypatch.setattr(
        "app.services.internetdb_client.search_internetdb_for_domain",
        fake_internetdb,
    )
    result = await shodan_client.search_shodan_for_domain(
        "example.com", ["203.0.113.10"]
    )

    assert result["source"] == "shodan_internetdb"
    assert result["configured"] is True
