import asyncio
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlsplit, urlunsplit

from app.agents.registry import Agent
from app.core.scope import configured_scope_domains, normalize_domain
from app.models.task import Task


AGENT_ID = "nito-web-security-headers-001"
AGENT_NAME = "NITO Web Security Headers"
AGENT_CAPABILITIES = ["web_security_headers", "http_security_headers"]
REQUEST_TIMEOUT_SECONDS = 8
MAX_REDIRECTS = 3
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-frame-options",
)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a previously validated IP address."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except BaseException:
            raw_socket.close()
            raise


def _resolve_public_ip(host: str) -> str:
    """Resolve once, reject non-public answers, and return the IP to pin."""
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("Target host could not be resolved") from exc

    addresses = []
    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0])
        except (IndexError, ValueError) as exc:
            raise ValueError("Target host returned an invalid IP address") from exc
        if address not in addresses:
            addresses.append(address)

    if not addresses:
        raise ValueError("Target host did not resolve to an IP address")
    if any(not address.is_global for address in addresses):
        raise ValueError("Target host resolves to a non-public IP address")

    return str(addresses[0])


def _validate_https_url(value: str, allowed_domains: set[str]) -> tuple[str, str]:
    parsed = urlsplit(value)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS targets and redirects are supported")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not accepted")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid target port") from exc
    if port not in (None, 443):
        raise ValueError("Only the standard HTTPS port is supported")
    if not parsed.hostname:
        raise ValueError("A fully-qualified target domain is required")

    host = normalize_domain(parsed.hostname)
    if host not in allowed_domains:
        raise ValueError("Target or redirect is outside the server-configured security scope")

    path = parsed.path or "/"
    if not path.startswith("/"):
        raise ValueError("Invalid HTTPS request path")
    request_path = path
    if parsed.query:
        request_path = f"{request_path}?{parsed.query}"

    safe_url = urlunsplit(("https", host, path, parsed.query, ""))
    return safe_url, request_path


def _normalize_target(value: str, allowed_domains: set[str]) -> tuple[str, str]:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("A target domain is required")

    target = value.strip()
    if "://" not in target:
        target = f"https://{target}"

    safe_url, request_path = _validate_https_url(target, allowed_domains)
    parsed = urlsplit(safe_url)
    if parsed.path not in ("", "/") or parsed.query:
        raise ValueError("Target must be a domain name or HTTPS origin without a path or query")
    return safe_url, request_path


def _inspect_https_target(
    target_url: str,
    request_path: str,
    allowed_domains: set[str],
    *,
    include_application_headers: bool = False,
) -> dict:
    current_url = target_url
    current_path = request_path
    redirect_count = 0

    while True:
        parsed = urlsplit(current_url)
        pinned_ip = _resolve_public_ip(parsed.hostname)
        connection = _PinnedHTTPSConnection(
            parsed.hostname,
            pinned_ip,
            port=443,
            timeout=REQUEST_TIMEOUT_SECONDS,
            context=ssl.create_default_context(),
        )
        response = None

        try:
            connection.request(
                "GET",
                current_path,
                headers={
                    "User-Agent": "NITO-Security-Audit/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            status_code = response.status
            response_headers = response.getheaders()

            if status_code in {301, 302, 303, 307, 308}:
                location = response.getheader("Location")
                if location:
                    if redirect_count >= MAX_REDIRECTS:
                        raise ValueError("HTTPS redirect limit exceeded")
                    next_url = urljoin(current_url, location)
                    current_url, current_path = _validate_https_url(
                        next_url, allowed_domains
                    )
                    redirect_count += 1
                    continue

            selected_headers = {}
            set_cookie_headers = []
            truncated_headers = []
            cookie_values_truncated = False
            application_header_names = {
                "access-control-allow-origin",
                "access-control-allow-credentials",
                "server",
                "x-powered-by",
            }
            for name, value in response_headers:
                key = name.casefold()
                if key in SECURITY_HEADERS or (
                    include_application_headers and key in application_header_names
                ):
                    if len(value) > 1024:
                        truncated_headers.append(key)
                    selected_headers[key] = value[:1024]
                elif include_application_headers and key == "set-cookie":
                    if len(set_cookie_headers) < 20:
                        if len(value) > 2048:
                            cookie_values_truncated = True
                        set_cookie_headers.append(value[:2048])

            missing_headers = [
                name for name in SECURITY_HEADERS if name not in selected_headers
            ]

            result = {
                "status_code": status_code,
                "final_host": parsed.hostname,
                "redirect_count": redirect_count,
                "headers": selected_headers,
                "missing_security_headers": missing_headers,
            }
            if include_application_headers:
                result["set_cookie_headers"] = set_cookie_headers
                result["truncated_headers"] = sorted(set(truncated_headers))
                result["cookie_values_truncated"] = cookie_values_truncated
                result["cookie_headers_truncated"] = len(
                    [
                        1 for name, _ in response_headers
                        if name.casefold() == "set-cookie"
                    ]
                ) > len(set_cookie_headers)
            return result
        finally:
            if response is not None:
                response.close()
            connection.close()


async def execute_web_security_headers(agent: Agent, task: Task) -> dict:
    """Inspect standard HTTPS response security headers for an in-scope domain."""
    task_parameters = task.input.get("parameters", task.input)
    if not isinstance(task_parameters, dict):
        raise ValueError("Task parameters must be an object")
    if "authorized_domains" in task.input or "authorized_domains" in task_parameters:
        raise ValueError(
            "Task-supplied authorized_domains are not accepted; configure scope on the server"
        )

    allowed_domains = configured_scope_domains()
    target_url, request_path = _normalize_target(
        task_parameters.get("target"), allowed_domains
    )
    result = await asyncio.to_thread(
        _inspect_https_target,
        target_url,
        request_path,
        allowed_domains,
    )
    target = urlsplit(target_url).hostname
    return {
        "success": True,
        "summary": f"Retrieved HTTPS security headers from {target}",
        "output": {
            "audit_type": "https_security_headers",
            "target": target,
            **result,
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "scope_enforced": True,
            "scope_source": "server_configuration",
        },
    }


def register_web_security_headers(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Read-only HTTPS security-header audit restricted to the "
                    "server-configured exact-domain allowlist."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_web_security_headers)
