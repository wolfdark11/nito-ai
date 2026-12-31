"""Passive DNS CNAME snapshot collection for Stage 4 priority 4.

The default resolver sends a bounded DNS CNAME query over UDP to the system
nameserver and checks address resolution with the system resolver. It is
passive metadata lookup only: it never sends HTTP requests to the CNAME
target, so out-of-scope takeover targets are not contacted.

Tests inject a fake resolver; no live network is used in CI.
"""

import random
import socket
import struct
from datetime import datetime, timezone
from typing import Any, Protocol

from app.core.scope import normalize_domain

MAX_CNAME_CHAIN = 10
MAX_DNS_HOSTS = 25
MAX_DNS_SNAPSHOT_AGE_HOURS = 168
DNS_TIMEOUT_SECONDS = 3.0
CNAME_RECORD_TYPE = 5
IN_CLASS = 1


class DnsResolver(Protocol):
    def lookup(self, host: str) -> dict[str, Any]: ...


def _read_nameserver() -> str | None:
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        return None
    return None


def _encode_name(host: str) -> bytes:
    encoded = bytearray()
    for label in host.rstrip(".").split("."):
        raw = label.encode("ascii", errors="ignore")[:63]
        if not raw:
            continue
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    return bytes(encoded)


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen: set[int] = set()
    current = offset
    while current < len(data):
        if current in seen:
            break
        seen.add(current)
        length = data[current]
        if length == 0:
            if not jumped:
                next_offset = current + 1
            break
        if length & 0xC0 == 0xC0:
            if current + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[current + 1]
            if not jumped:
                next_offset = current + 2
            jumped = True
            current = pointer
            continue
        current += 1
        label = data[current : current + length].decode("ascii", errors="ignore")
        if label:
            labels.append(label)
        current += length
    return ".".join(labels), next_offset


def _query_cname(
    host: str, nameserver: str, timeout: float
) -> tuple[str, str | None]:
    """Return (rcode_kind, cname_target). rcode_kind is ok/nxdomain/error."""
    query_id = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    question = _encode_name(host) + struct.pack("!HH", CNAME_RECORD_TYPE, IN_CLASS)
    packet = header + question
    family = socket.AF_INET6 if ":" in nameserver else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (nameserver, 53))
        data, _ = sock.recvfrom(4096)
    if len(data) < 12:
        return "error", None
    _rid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x000F
    if rcode == 3:
        return "nxdomain", None
    if rcode != 0:
        return "error", None
    offset = 12
    for _ in range(qdcount):
        _name, offset = _decode_name(data, offset)
        offset += 4
    for _ in range(max(0, min(ancount, 32))):
        _name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(
            "!HHIH", data[offset : offset + 10]
        )
        offset += 10
        rdata_end = offset + rdlength
        if rtype == CNAME_RECORD_TYPE and rdata_end <= len(data):
            target, _ = _decode_name(data, offset)
            if target:
                return "ok", target.lower().rstrip(".")
        offset = rdata_end
    return "ok", None


class SystemDnsResolver:
    """Bounded CNAME chain + A/AAAA status using the system resolver."""

    def __init__(self, timeout: float = DNS_TIMEOUT_SECONDS) -> None:
        self._timeout = timeout

    def lookup(self, host: str) -> dict[str, Any]:
        normalized = normalize_domain(host)
        chain: list[str] = []
        current = normalized
        status = "ok"
        nameserver = _read_nameserver()
        if nameserver:
            for _ in range(MAX_CNAME_CHAIN):
                try:
                    status, target = _query_cname(current, nameserver, self._timeout)
                except (OSError, TimeoutError):
                    status = "timeout"
                    break
                if status != "ok" or not target or target == current:
                    break
                if target in chain:
                    break
                chain.append(target)
                current = target
        checked_at = datetime.now(timezone.utc).isoformat()
        if status == "nxdomain":
            return {
                "host": normalized,
                "cname_chain": chain,
                "resolution": {
                    "status": "nxdomain",
                    "addresses": [],
                    "checked_at": checked_at,
                },
            }
        final_host = chain[-1] if chain else normalized
        try:
            results = socket.getaddrinfo(
                final_host, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )
            addresses = sorted({record[4][0] for record in results if record[4]})
        except socket.gaierror:
            addresses = []
        except OSError:
            return {
                "host": normalized,
                "cname_chain": chain,
                "resolution": {
                    "status": "timeout",
                    "addresses": [],
                    "checked_at": checked_at,
                },
            }
        resolution_status = "resolved" if addresses else "no_addresses"
        return {
            "host": normalized,
            "cname_chain": chain,
            "resolution": {
                "status": resolution_status,
                "addresses": addresses[:20],
                "checked_at": checked_at,
            },
        }


def resolve_host(host: str, *, resolver: DnsResolver | None = None) -> dict[str, Any]:
    """Return a bounded DNS snapshot for one host. Never raises on lookup errors."""
    try:
        normalized = normalize_domain(host)
    except ValueError:
        return {
            "host": "",
            "cname_chain": [],
            "resolution": {"status": "error", "addresses": []},
        }
    active = resolver or SystemDnsResolver()
    try:
        result = active.lookup(normalized)
    except Exception:
        result = {}
    chain = result.get("cname_chain")
    chain_list = [
        str(item).strip().rstrip(".").lower()
        for item in (chain if isinstance(chain, list) else [])[:MAX_CNAME_CHAIN]
        if isinstance(item, str) and item.strip()
    ]
    resolution = (
        result.get("resolution") if isinstance(result.get("resolution"), dict) else {}
    )
    addresses = [
        str(item)
        for item in (resolution.get("addresses") or [])[:20]
        if isinstance(item, str)
    ]
    status = str(resolution.get("status") or "error")[:32]
    normalized_resolution: dict[str, Any] = {
        "status": status,
        "addresses": addresses,
    }
    checked_at = resolution.get("checked_at")
    if isinstance(checked_at, str) and checked_at.strip():
        normalized_resolution["checked_at"] = checked_at.strip()[:64]
    return {
        "host": normalized,
        "cname_chain": chain_list,
        "resolution": normalized_resolution,
    }


def collect_dns_records(
    hosts: list[str], *, resolver: DnsResolver | None = None
) -> list[dict[str, Any]]:
    """Return bounded DNS snapshots for unique hosts. Never requests HTTP."""
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for host in hosts:
        if len(records) >= MAX_DNS_HOSTS:
            break
        if not isinstance(host, str):
            continue
        try:
            normalized = normalize_domain(host)
        except ValueError:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        records.append(resolve_host(normalized, resolver=resolver))
    return records
