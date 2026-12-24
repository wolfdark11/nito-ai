import json

import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.services import certificate_transparency as ct


@pytest.mark.anyio
async def test_ct_lookup_filters_wildcards_and_out_of_scope_names(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setenv(ct.CT_ENABLED_ENV, "true")
    payload = [
        {
            "name_value": "*.example.com\napi.example.com\noutside.test",
            "common_name": "www.example.com",
            "issuer_name": "Example CA",
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2027-01-01T00:00:00",
            "entry_timestamp": "2026-01-02T00:00:00",
        },
        {"name_value": "attackerexample.com"},
        {"name_value": "example.com.evil.test"},
    ]

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit):
            assert limit == ct.CT_MAX_RESPONSE_BYTES + 1
            return json.dumps(payload).encode()

    def fake_urlopen(request, timeout):
        assert "crt.sh" in request.full_url
        assert timeout == ct.CT_TIMEOUT_SECONDS
        return FakeResponse()

    monkeypatch.setattr(ct, "urlopen", fake_urlopen)
    result = await ct.search_certificate_transparency("EXAMPLE.COM.")

    assert result["enabled"] is True
    assert result["source"] == "crt.sh"
    assert result["subdomains"] == ["api.example.com", "www.example.com"]
    assert result["records_matching_scope"] == 1
    assert result["ownership_verified"] is False


@pytest.mark.anyio
async def test_ct_lookup_is_opt_in(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.delenv(ct.CT_ENABLED_ENV, raising=False)

    def unexpected_request(*args, **kwargs):
        raise AssertionError("CT lookup must remain disabled by default")

    monkeypatch.setattr(ct, "urlopen", unexpected_request)
    result = await ct.search_certificate_transparency("example.com")

    assert result["enabled"] is False
    assert result["subdomains"] == []


@pytest.mark.anyio
async def test_ct_lookup_rejects_out_of_scope_before_request(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setenv(ct.CT_ENABLED_ENV, "true")

    def unexpected_request(*args, **kwargs):
        raise AssertionError("Out-of-scope targets must be rejected before lookup")

    monkeypatch.setattr(ct, "urlopen", unexpected_request)
    with pytest.raises(ValueError, match="outside"):
        await ct.search_certificate_transparency("outside.test")


@pytest.mark.anyio
async def test_ct_lookup_reports_provider_errors_without_response_data(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "example.com")
    monkeypatch.setenv(ct.CT_ENABLED_ENV, "true")

    def fail_request(*args, **kwargs):
        raise OSError("private provider response")

    monkeypatch.setattr(ct, "urlopen", fail_request)
    with pytest.raises(RuntimeError, match="OSError") as error:
        await ct.search_certificate_transparency("example.com")
    assert "private provider response" not in str(error.value)
