# Web Security Headers Agent v1

The NITO Web Security Headers agent performs a read-only HTTPS request and reports selected response security headers.

## Scope and request limits

The agent uses the shared server-side allowlist configured through `NITO_SECURITY_ALLOWED_DOMAINS`. The operator must verify permission before adding a domain. Task callers cannot expand the allowlist.

Each task provides only a domain or HTTPS origin:

```json
{
  "title": "Review example.com response headers",
  "input": {
    "target": "example.com",
    "required_capabilities": ["web_security_headers"]
  }
}
```

The Orchestrator selects the agent using its `web_security_headers` capability.

The agent:
- Uses HTTPS with normal certificate verification.
- Sends only a `GET /` request with no cookies, credentials, or request body.
- Uses the standard HTTPS port only and an 8-second connection timeout.
- Follows at most three redirects, and validates every redirect against the same exact-domain allowlist before connecting.
- Rejects HTTP URLs, non-standard ports, out-of-scope redirects, and URL credentials.
- Does not read or store the response body.
- Does not perform port scanning, crawling, exploitation, or authentication attempts.

## Reported headers

The result includes any present values and a list of missing headers from:
- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- X-Frame-Options

Missing headers are observations, not automatic proof of a vulnerability. Whether a header is appropriate depends on the application and deployment.

## Execution

The agent is registered at backend startup and runs through the existing Agent Orchestrator and Execution Engine. Execution history is recorded by the existing engine.
