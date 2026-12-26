"""Read-only Shodan search integration for explicitly scoped asset inventory.

This client queries Shodan's existing index. It does not initiate scans or probes.
"""
import asyncio
import json
import os
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.core.scope import configured_scope_domains, normalize_domain


SHODAN_API_KEY_ENV = "NITO_SHODAN_API_KEY"
SHODAN_INTERNETDB_ENABLED_ENV = "NITO_SHODAN_INTERNETDB_ENABLED"
SHODAN_TIMEOUT_SECONDS = 15
SHODAN_MAX_RESULTS = 100
SHODAN_API_URL = "https://api.shodan.io/shodan/host/search"


def is_enrichment_configured() -> bool:
    """Return whether Shodan or its optional InternetDB fallback is enabled."""
    return bool(os.environ.get(SHODAN_API_KEY_ENV, "").strip()) or (
        os.environ.get(SHODAN_INTERNETDB_ENABLED_ENV, "").strip().casefold() == "true"
    )


def _in_scope(hostname: str, target: str) -> bool:
    try:
        normalized = normalize_domain(hostname)
    except ValueError:
        return False
    return normalized == target or normalized.endswith("." + target)


def _cloud_provider_hint(match: dict) -> str | None:
    text = " ".join(
        str(match.get(key) or "")
        for key in ("org", "isp", "asn", "cloud")
    ).casefold()
    hints = (
        ("aws", "AWS"),
        ("amazon", "AWS"),
        ("microsoft", "Azure"),
        ("azure", "Azure"),
        ("google", "Google Cloud"),
        ("oracle", "Oracle Cloud"),
        ("digitalocean", "DigitalOcean"),
        ("cloudflare", "Cloudflare"),
    )
    for marker, provider in hints:
        if marker in text:
            return provider
    return None


def _search_sync(target: str, api_key: str) -> dict:
    query = f"hostname:{target}"
    url = SHODAN_API_URL + "?" + urlencode(
        {"key": api_key, "query": query, "minify": "true"}
    )
    request = Request(url, headers={"Accept": "application/json"})
    with urlopen(request, timeout=SHODAN_TIMEOUT_SECONDS) as response:
        payload = json.loads(response.read(SHODAN_MAX_RESULTS * 65536))

    matches = payload.get("matches", [])
    subdomains = set()
    services = []
    technologies = set()
    cloud_hints = set()
    for match in matches[:SHODAN_MAX_RESULTS]:
        hostnames = {
            value for value in (match.get("hostnames") or [])
            if isinstance(value, str) and _in_scope(value, target)
        }
        domains = {
            value for value in (match.get("domains") or [])
            if isinstance(value, str) and _in_scope(value, target)
        }
        if not hostnames and not domains:
            continue
        subdomains.update(host for host in hostnames | domains if host != target)

        http = match.get("http") if isinstance(match.get("http"), dict) else {}
        ssl = match.get("ssl") if isinstance(match.get("ssl"), dict) else {}
        technology_values = [
            match.get("product"),
            match.get("version"),
            match.get("os"),
            http.get("server"),
            http.get("title"),
        ]
        technologies.update(
            str(value)[:200] for value in technology_values
            if isinstance(value, (str, int)) and str(value).strip()
        )
        cloud_hint = _cloud_provider_hint(match)
        if cloud_hint:
            cloud_hints.add(cloud_hint)

        services.append({
            "ip": match.get("ip_str"),
            "port": match.get("port"),
            "transport": match.get("transport"),
            "product": match.get("product"),
            "version": match.get("version"),
            "organization": match.get("org"),
            "isp": match.get("isp"),
            "hostnames": sorted(hostnames),
            "domains": sorted(domains),
            "observed_at": match.get("timestamp"),
            "http": {
                key: (str(http.get(key))[:500] if key == "html" else http.get(key))
                for key in ("server", "title", "html")
                if key in http
            },
            "ssl": {
                "subject": ssl.get("cert", {}).get("subject")
                if isinstance(ssl.get("cert"), dict) else None,
                "issuer": ssl.get("cert", {}).get("issuer")
                if isinstance(ssl.get("cert"), dict) else None,
            },
            "cloud_provider_hint": cloud_hint,
        })

    return {
        "source": "shodan",
        "query": query,
        "total_matches": payload.get("total", len(matches)),
        "received_matches": len(matches),
        "returned_matches": len(services),
        "filtered_out_of_scope": len(matches) - len(services),
        "truncated": payload.get("total", len(matches)) > len(matches),
        "subdomains": sorted(subdomains),
        "services": services,
        "technologies": sorted(technologies),
        "cloud_provider_hints": sorted(cloud_hints),
    }


async def _search_internetdb_fallback(target: str, addresses: list[str] | None) -> dict:
    from app.services.internetdb_client import search_internetdb_for_domain

    try:
        return await asyncio.wait_for(
            search_internetdb_for_domain(target, addresses),
            timeout=SHODAN_TIMEOUT_SECONDS + 5,
        )
    except Exception as exc:
        raise RuntimeError(
            f"InternetDB enrichment failed ({type(exc).__name__})"
        ) from exc


async def search_shodan_for_domain(
    target_value: str, addresses: list[str] | None = None
) -> dict:
    """Use paid Shodan search when configured, otherwise optional InternetDB."""
    target = normalize_domain(target_value)
    if target not in configured_scope_domains():
        raise ValueError("Target is outside the server-configured security scope")

    api_key = os.environ.get(SHODAN_API_KEY_ENV, "").strip()
    if not api_key:
        if os.environ.get(SHODAN_INTERNETDB_ENABLED_ENV, "").strip().casefold() == "true":
            return await _search_internetdb_fallback(target, addresses)
        return {
            "configured": False,
            "source": "shodan",
            "message": (
                f"{SHODAN_API_KEY_ENV} is not configured and "
                f"{SHODAN_INTERNETDB_ENABLED_ENV} is not enabled"
            ),
            "subdomains": [],
            "services": [],
            "technologies": [],
            "cloud_provider_hints": [],
        }

    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(_search_sync, target, api_key),
            timeout=SHODAN_TIMEOUT_SECONDS + 2,
        )
    except Exception as exc:
        # Keep credentials and provider response bodies out of task errors.
        if os.environ.get(SHODAN_INTERNETDB_ENABLED_ENV, "").strip().casefold() == "true":
            return await _search_internetdb_fallback(target, addresses)
        raise RuntimeError(
            f"Shodan lookup failed ({type(exc).__name__})"
        ) from exc
    result["configured"] = True
    return result
