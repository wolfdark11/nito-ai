"""Bounded passive TLS metadata collection.

The collector opens one TLS handshake to an in-scope host on port 443 and
reads protocol, cipher name, and certificate metadata. It never sends HTTP
data. Tests inject a fake probe; CI never opens a network connection.
"""

import socket
import ssl
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable

from app.core.scope import configured_scope_domains, normalize_domain
from app.services.passive_capture import build_tls_snapshot

TLS_PORT = 443
TLS_TIMEOUT_SECONDS = 3.0
MAX_TLS_CERT_DECODE_BYTES = 64 * 1024


def _format_peer_field(cert: dict[str, Any], field: str) -> str:
    value = cert.get(field)
    if not isinstance(value, (list, tuple)):
        return ""
    parts: list[str] = []
    for group in value:
        if not isinstance(group, (list, tuple)):
            continue
        for pair in group:
            if (
                isinstance(pair, (list, tuple))
                and len(pair) == 2
                and isinstance(pair[0], str)
                and isinstance(pair[1], str)
            ):
                parts.append(f"{pair[0]}={pair[1]}")
    return ", ".join(parts)[:512]


def _to_iso_time(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    text = value.strip()
    try:
        parsed = datetime.strptime(text, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return text[:120]
    return parsed.replace(tzinfo=timezone.utc).isoformat()


def _decode_certificate(der: bytes) -> dict[str, Any]:
    if not der or len(der) > MAX_TLS_CERT_DECODE_BYTES:
        return {}
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    try:
        pem_text = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".pem", encoding="ascii", delete=True
        ) as handle:
            handle.write(pem_text)
            handle.flush()
            cert = decoder(handle.name)
    except (OSError, ValueError, ssl.SSLError):
        return {}
    return cert if isinstance(cert, dict) else {}


def _probe_tls(host: str, port: int, timeout: float) -> dict[str, Any]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True) or b""
            cipher = tls_sock.cipher()
            return {
                "protocol": tls_sock.version() or "",
                "cipher": str(cipher[0]) if isinstance(cipher, tuple) and cipher else "",
                "certificate": _decode_certificate(der),
            }


def collect_tls_metadata(
    host: str,
    *,
    port: int = TLS_PORT,
    timeout: float = TLS_TIMEOUT_SECONDS,
    probe: Callable[[str, int, float], dict[str, Any]] | None = None,
) -> dict[str, str] | None:
    """Return a bounded TLS snapshot for one in-scope host, or None."""
    try:
        normalized = normalize_domain(host)
    except ValueError:
        return None
    try:
        allowed = configured_scope_domains()
    except ValueError:
        return None
    if normalized not in allowed:
        return None
    if port != TLS_PORT:
        return None
    bounded_timeout = max(0.2, min(float(timeout), 5.0))
    active_probe = probe or _probe_tls
    try:
        raw = active_probe(normalized, port, bounded_timeout)
    except (OSError, ssl.SSLError, ValueError, TimeoutError):
        return None
    if not isinstance(raw, dict):
        return None
    cert = raw.get("certificate")
    cert = cert if isinstance(cert, dict) else {}
    values: dict[str, Any] = {
        "protocol": raw.get("protocol") or "",
        "cipher": raw.get("cipher") or "",
        "issuer": _format_peer_field(cert, "issuer"),
        "subject": _format_peer_field(cert, "subject"),
        "not_before": _to_iso_time(cert.get("notBefore")),
        "not_after": _to_iso_time(cert.get("notAfter")),
    }
    snapshot = build_tls_snapshot(values)
    return snapshot
