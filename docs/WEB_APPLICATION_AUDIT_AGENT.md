# Web Application Audit Agent

The built-in Web Application Audit agent performs a single, read-only HTTPS
request to the root path of an exact server-allowlisted domain. It analyzes
selected response metadata only. It is not a crawler, vulnerability scanner,
or compliance certification.

## Scope and request limits

- The target must be an exact domain in the server-side
  `NITO_SECURITY_ALLOWED_DOMAINS` allowlist.
- Only HTTPS on the standard port is accepted.
- The connection uses normal TLS certificate verification and pins the
  validated DNS answer for each connection.
- At most three HTTPS redirects are followed, and every redirect is checked
  against the same exact-domain allowlist before connecting.
- The agent sends one initial `GET /` request with no request body, cookies, or
  authentication credentials, and follows at most three additional in-scope
  HTTPS redirects.
- The response body is never read.
- At most 20 Set-Cookie headers are inspected, with each value bounded to
  2,048 characters. Selected response header values are bounded to 1,024
  characters. Any count or value truncation is reported as an informational
  finding. Cookie values and names are never included in the persisted result.

Task input cannot supply or expand the server-side domain allowlist.

## Checks

The agent reports:
- Missing baseline response security headers.
- HSTS max-age missing or shorter than 180 days.
- CSP script policies containing `unsafe-eval`, `unsafe-inline`, or a
  wildcard script source. The audit respects `script-src-elem` precedence
  for script elements and suppresses `unsafe-inline` only when a syntactically valid, Base64-decodable, case-sensitive nonce of at least 128 bits or correctly sized SHA-256, SHA-384, or SHA-512 hash source is present.
- Cookies missing Secure, HttpOnly, or SameSite attributes.
- Wildcard `Access-Control-Allow-Origin`, with higher severity when
  `Access-Control-Allow-Credentials: true` is also present.
- Presence of Server or X-Powered-By technology-disclosure headers.
- Whether the bounded cookie inspection limit was reached.

Findings are indicators for operator review. Application requirements and
deployment context can change whether a particular header or policy is
appropriate. In particular, a wildcard CORS policy may be intentional for
public resources that do not expose credentials.

## Result handling

The output contains the target, final host, HTTP status, redirect count,
selected security/CORS headers, missing security headers, parsed cookie count,
and structured findings. It deliberately omits raw Set-Cookie values and
technology header values.

The Report Generation agent can consume the structured findings and missing
security-header list when this agent is a direct dependency of a report step.
The report target must match any dependency target included in its output.

## Execution

The agent is registered during backend startup and runs through the existing
Agent Orchestrator and Execution Engine. Every task receives the normal
execution timeout and persisted execution-history handling.
