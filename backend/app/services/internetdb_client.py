"""Free, read-only InternetDB enrichment for server-allowlisted IPs.

InternetDB is a third-party index. This client never probes target hosts.
Use is subject to Shodan's published terms, including its non-commercial limit.
"""
import asyncio
import ipaddress
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app.core.scope import configured_scope_domains, normalize_domain


INTERNETDB_TIMEOUT_SECONDS = 10
INTERNETDB_MAX_IPS = 20
INTERNETDB_MAX_CONCURRENCY = 4
INTERNETDB_MAX_RESPONSE_BYTES = 65536
INTERNETDB_URL = "https://internetdb.shodan.io/"


def _in_scope(hostname: str, target: str) -> bool:
    try:
        normalized = normalize_domain(hostname)
    except ValueError:
        return False
    return normalized == target or normalized.endswith("." + target)


def _lookup_sync(ip: str) -> dict | None:
    request = Request(
        INTERNETDB_URL + ip,
        headers={"Accept": "application/json", "User-Agent": "NITO-AI-AssetInventory/1.0"},
    )
    try:
        with urlopen(request, timeout=INTERNETDB_TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read(INTERNETDB_MAX_RESPONSE_BYTES))
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    if not isinstance(payload, dict):
        return None
    return payload


async def search_internetdb_for_domain(target_value: str, addresses: list[str] | None = None) -> dict:
    """Enrich DNS-resolved IPs from InternetDB after exact server-scope validation."""
    target = normalize_domain(target_value)
    if target not in configured_scope_domains():
        raise ValueError("Target is outside the server-configured security scope")

    valid_ips = []
    for value in addresses or []:
        try:
            ip = str(ipaddress.ip_address(value))
        except (ValueError, TypeError):
            continue
        if ip not in valid_ips:
            valid_ips.append(ip)
        if len(valid_ips) >= INTERNETDB_MAX_IPS:
            break

    if not valid_ips:
        return {
            "configured": True,
            "source": "shodan_internetdb",
            "message": "No DNS-resolved IP addresses were available for enrichment",
            "subdomains": [],
            "services": [],
            "technologies": [],
            "cloud_provider_hints": [],
            "ip_observations": [],
            "queried_ip_count": 0,
            "truncated": False,
        }

    semaphore = asyncio.Semaphore(INTERNETDB_MAX_CONCURRENCY)

    async def lookup(ip: str):
        async with semaphore:
            return await asyncio.to_thread(_lookup_sync, ip)

    results = await asyncio.gather(*(lookup(ip) for ip in valid_ips), return_exceptions=True)
    observations = []
    services = []
    subdomains = set()
    technologies = set()
    errors = 0

    for ip, result in zip(valid_ips, results):
        if isinstance(result, BaseException):
            errors += 1
            continue
        if not isinstance(result, dict):
            continue

        hostnames = sorted({
            value for value in (result.get("hostnames") or [])
            if isinstance(value, str) and _in_scope(value, target)
        })
        subdomains.update(name for name in hostnames if name != target)

        ports = []
        for port in result.get("ports", [])[:64]:
            if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
                ports.append(port)
                services.append({
                    "ip": ip,
                    "port": port,
                    "transport": None,
                    "product": None,
                    "version": None,
                    "organization": None,
                    "isp": None,
                    "hostnames": hostnames,
                    "domains": hostnames,
                    "observed_at": None,
                    "source": "shodan_internetdb",
                    "attribution": "ip_level_observation_shared_hosting_possible",
                })

        cpes = [value[:200] for value in result.get("cpes", [])[:100] if isinstance(value, str)]
        tags = [value[:100] for value in result.get("tags", [])[:50] if isinstance(value, str)]
        vulns = [value[:40] for value in result.get("vulns", [])[:100] if isinstance(value, str)]
        technologies.update(cpes)
        observations.append({
            "ip": ip,
            "ports": ports,
            "cpes": cpes,
            "tags": tags,
            "vulnerabilities": vulns,
            "vulnerability_verification": "InternetDB may include verified and unverified entries",
            "hostnames": hostnames,
            "source": "shodan_internetdb",
            "attribution": "IP-level data; shared hosting or CDN association is possible",
        })

    return {
        "configured": True,
        "source": "shodan_internetdb",
        "subdomains": sorted(subdomains),
        "services": services,
        "technologies": sorted(technologies),
        "cloud_provider_hints": [],
        "ip_observations": observations,
        "queried_ip_count": len(valid_ips),
        "successful_ip_count": len(observations),
        "lookup_errors": errors,
        "truncated": len(addresses or []) > INTERNETDB_MAX_IPS,
        "collection_limits": {
            "max_ips": INTERNETDB_MAX_IPS,
            "max_concurrency": INTERNETDB_MAX_CONCURRENCY,
            "active_scanning_performed": False,
        },
        "attribution_note": "Ports, CPEs and vulnerability entries describe the IP, not necessarily the named domain.",
    }
