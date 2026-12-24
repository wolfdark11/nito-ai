"""Read-only certificate-transparency lookup for scoped subdomain inventory."""
import asyncio
import json
import os
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.core.scope import configured_scope_domains, normalize_domain


CT_ENABLED_ENV = "NITO_CERTIFICATE_TRANSPARENCY_ENABLED"
CT_TIMEOUT_SECONDS = 12
CT_MAX_RESPONSE_BYTES = 2_000_000
CT_MAX_RECORDS = 5_000
CT_URL = "https://crt.sh/"


def _in_scope(hostname: str, target: str) -> bool:
    candidate = hostname.strip().lower()
    if candidate.startswith("*."):
        candidate = candidate[2:]
    try:
        normalized = normalize_domain(candidate)
    except ValueError:
        return False
    return normalized == target or normalized.endswith("." + target)


def _lookup_sync(target: str) -> dict:
    query = "%25." + target
    url = CT_URL + "?" + urlencode({"q": query, "output": "json"})
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "NITO-AI-passive-inventory"})
    with urlopen(request, timeout=CT_TIMEOUT_SECONDS) as response:
        raw_payload = response.read(CT_MAX_RESPONSE_BYTES + 1)
    if len(raw_payload) > CT_MAX_RESPONSE_BYTES:
        raise ValueError("Certificate transparency response exceeded the size limit")
    payload = json.loads(raw_payload)
    if not isinstance(payload, list):
        raise ValueError("Certificate transparency provider returned an invalid response")
    if len(payload) > CT_MAX_RECORDS:
        payload = payload[:CT_MAX_RECORDS]

    names = set()
    observations = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        raw_names = []
        for field in ("name_value", "common_name"):
            value = row.get(field)
            if isinstance(value, str):
                raw_names.extend(value.splitlines())
        matched = sorted({
            name.strip().lower()
            for name in raw_names
            if _in_scope(name, target)
        })
        if not matched:
            continue
        names.update(name[2:] if name.startswith("*.") else name for name in matched)
        observations.append({
            "names": matched,
            "issuer": str(row.get("issuer_name") or "")[:300],
            "not_before": row.get("not_before"),
            "not_after": row.get("not_after"),
            "entry_timestamp": row.get("entry_timestamp"),
        })

    return {
        "enabled": True,
        "source": "crt.sh",
        "query": query,
        "subdomains": sorted(name for name in names if name != target),
        "certificate_observations": observations[:CT_MAX_RECORDS],
        "records_returned": len(payload),
        "records_matching_scope": len(observations),
        "truncated": len(payload) == CT_MAX_RECORDS,
        "evidence_type": "certificate_transparency_log_observation",
        "ownership_verified": False,
    }


async def search_certificate_transparency(target_value: str) -> dict:
    """Return passive CT observations only for an exact server-allowlisted domain."""
    target = normalize_domain(target_value)
    if target not in configured_scope_domains():
        raise ValueError("Target is outside the server-configured security scope")
    if os.environ.get(CT_ENABLED_ENV, "").strip().casefold() != "true":
        return {
            "enabled": False,
            "source": "crt.sh",
            "subdomains": [],
            "certificate_observations": [],
            "message": f"{CT_ENABLED_ENV} is not enabled",
            "ownership_verified": False,
        }
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_lookup_sync, target),
            timeout=CT_TIMEOUT_SECONDS + 2,
        )
    except Exception as exc:
        # Do not expose provider response bodies or request details in task output.
        raise RuntimeError(
            f"Certificate transparency lookup failed ({type(exc).__name__})"
        ) from exc
