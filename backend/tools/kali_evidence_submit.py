"""Submit a reviewed offline Kali evidence JSON export to NITO.

This client only transfers a JSON document. It does not launch audit tools,
execute shell commands, or inspect targets.
"""
import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


MAX_EXPORT_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 128 * 1024
ENDPOINT_PATH = "/integrations/kali/evidence"


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_endpoint(url: str, *, allow_insecure_private_network: bool = False) -> str:
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"https", "http"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != ENDPOINT_PATH
    ):
        raise ValueError("Endpoint must be an HTTPS URL ending in /integrations/kali/evidence")

    if parsed.scheme == "http":
        host = parsed.hostname.casefold()
        if host == "localhost":
            return url
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("Plain HTTP is allowed only for localhost or a private IP literal") from exc
        if not (
            address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_reserved
            and not address.is_multicast
        ):
            raise ValueError("Plain HTTP requires a private unicast address")
        if not allow_insecure_private_network:
            raise ValueError(
                "Private-network HTTP requires the explicit "
                "--allow-insecure-private-network option"
            )

    return url


def load_export(path: str) -> bytes:
    with Path(path).open("rb") as source_file:
        data = source_file.read(MAX_EXPORT_BYTES + 1)
    if not data or len(data) > MAX_EXPORT_BYTES:
        raise ValueError(f"Evidence export must be between 1 and {MAX_EXPORT_BYTES} bytes")
    payload = json.loads(data)
    if not isinstance(payload, dict) or payload.get("source") != "kali_offline_export":
        raise ValueError("Input must be a JSON object with source=kali_offline_export")
    return data


def submit(endpoint: str, export: bytes, approval_key: str) -> dict:
    request = Request(
        endpoint,
        data=export,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Nito-Approval-Key": approval_key,
            "User-Agent": "NITO-Kali-Offline-Evidence-Submitter/1.0",
        },
        method="POST",
    )
    opener = build_opener(ProxyHandler({}), NoRedirectHandler())
    with opener.open(request, timeout=10) as response:
        response_body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(response_body) > MAX_RESPONSE_BYTES:
        raise ValueError("NITO response exceeded the configured size limit")
    result = json.loads(response_body)
    if not isinstance(result, dict) or not result.get("id"):
        raise ValueError("NITO returned an unexpected task response")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Submit a reviewed offline Kali evidence export to NITO.")
    parser.add_argument("--url", required=True, help="NITO integration endpoint URL")
    parser.add_argument("--input", required=True, help="Path to the reviewed JSON evidence export")
    parser.add_argument(
        "--allow-insecure-private-network",
        action="store_true",
        help="Allow HTTP only to a private IP literal; prefer HTTPS whenever available",
    )
    args = parser.parse_args()

    approval_key = os.environ.get("NITO_APPROVAL_KEY", "")
    if not approval_key:
        print("NITO_APPROVAL_KEY environment variable is required.", file=sys.stderr)
        return 2

    try:
        endpoint = validate_endpoint(
            args.url,
            allow_insecure_private_network=args.allow_insecure_private_network,
        )
        export = load_export(args.input)
        task = submit(endpoint, export, approval_key)
    except (OSError, ValueError, HTTPError, URLError, json.JSONDecodeError) as exc:
        # Never print request headers, request bodies, or server-provided secrets.
        status = getattr(exc, "code", None)
        message = f"HTTP request failed with status {status}" if status else "Evidence submission failed"
        print(message, file=sys.stderr)
        return 1

    print(f"Evidence accepted. Task ID: {task['id']} (status: {task.get('status', 'pending')}).")
    print("The task remains pending; review it in NITO and queue it separately.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
