import json

import pytest

from tools.kali_evidence_submit import (
    ENDPOINT_PATH,
    MAX_EXPORT_BYTES,
    load_export,
    validate_endpoint,
)


def test_submitter_accepts_https_endpoint_and_loopback_http():
    assert validate_endpoint(f"https://nito.example{ENDPOINT_PATH}") == (
        f"https://nito.example{ENDPOINT_PATH}"
    )
    assert validate_endpoint(f"http://localhost:8000{ENDPOINT_PATH}") == (
        f"http://localhost:8000{ENDPOINT_PATH}"
    )


def test_submitter_requires_opt_in_for_private_network_http():
    endpoint = f"http://192.168.56.1:8000{ENDPOINT_PATH}"
    with pytest.raises(ValueError, match="explicit"):
        validate_endpoint(endpoint)

    assert validate_endpoint(
        endpoint,
        allow_insecure_private_network=True,
    ) == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        f"http://example.com{ENDPOINT_PATH}",
        f"http://8.8.8.8{ENDPOINT_PATH}",
        f"https://user:password@nito.example{ENDPOINT_PATH}",
        f"https://nito.example{ENDPOINT_PATH}?token=secret",
        f"https://nito.example{ENDPOINT_PATH}#fragment",
        f"https://nito.example{ENDPOINT_PATH}/",
    ],
)
def test_submitter_rejects_unsafe_or_ambiguous_endpoints(endpoint):
    with pytest.raises(ValueError):
        validate_endpoint(endpoint, allow_insecure_private_network=True)


def test_submitter_loads_only_bounded_offline_json(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text(
        json.dumps(
            {
                "source": "kali_offline_export",
                "target": "kali.example.test",
                "source_tool": "manual-export",
                "collected_at": "2026-12-24T10:00:00Z",
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    assert json.loads(load_export(str(path)))["source"] == "kali_offline_export"


def test_submitter_rejects_wrong_source_and_oversized_exports(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text('{"source":"live_scan"}', encoding="utf-8")
    with pytest.raises(ValueError, match="source=kali_offline_export"):
        load_export(str(path))

    path.write_bytes(b" " * (MAX_EXPORT_BYTES + 1))
    with pytest.raises(ValueError, match="between 1 and"):
        load_export(str(path))
