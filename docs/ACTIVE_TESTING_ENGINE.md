# Active Testing Engine Implementation Notes

This document describes the implemented stages of the Active Testing Engine.
The original design in `docs/ACTIVE_TESTING_DESIGN.md` remains the safety baseline.

## Safety model

- Active testing is **off by default**: set `NITO_ACTIVE_TESTING_ENABLED=true` to enable it.
- All API endpoints require the existing operator authentication dependency (`require_approval_principal`).
- Test definitions are operator-created and cannot include status, approval, or AI-generated authorization fields.
- Execution requires an explicit approval record bound to the immutable SHA-256 digest of the definition.
- Every request passes through the policy gate before dispatch. Out-of-scope or ambiguous URLs, non-GET/HEAD methods, private destinations when DNS pinning is configured, expired approvals, emergency stop, and cancelled tests fail closed.
- Redirects are never followed. An out-of-scope `Location` blocks the run and records a `scope_violation` audit event.
- Initial modules are non-destructive: security headers, CORS configuration, information disclosure, open redirect, CSRF form configuration, cookie attributes, HSTS/TLS policy, fixed benign canary XSS indicator, API headers, and authentication challenge observation.
- No shell, arbitrary payloads, file access, browser automation, credential attacks, data extraction, or denial-of-service actions exist.
- Execution is bounded by a request budget (max 3), timeout (max 15s), response-size limit (max 64 KiB), one running run per test, global concurrency limit (`NITO_ACTIVE_TESTING_MAX_CONCURRENT_RUNS`, default 1), and no retries.
- Responses and headers are redacted before persistence. Cookie values are never stored.
- Detection and verification are separate functions. Results use `detected`/`verified` states and are never labelled as a confirmed vulnerability automatically. Hypothesis status stays under operator control.

## Lifecycle

`draft -> pending_approval -> approved -> running -> completed | failed | cancelled | blocked`

Invalid transitions are rejected and audited. Audit and approval records are append-only SQLite records protected by triggers.

## Environment controls

- `NITO_ACTIVE_TESTING_ENABLED` (default off)
- `NITO_ACTIVE_TESTING_EMERGENCY_STOP` (environment kill switch, default off)
- `NITO_ACTIVE_TESTING_MAX_CONCURRENT_RUNS` (default 1, capped at 2)
- `NITO_ACTIVE_TESTING_REQUIRE_DUAL_CONTROL` (optional; approver must differ from requester)
- `NITO_DNS_PINNING_ENABLED` (default on). When on, the policy gate resolves each target host and denies private, loopback, link-local, multicast, reserved, and cloud-metadata addresses, closing DNS-rebinding bypasses. Set to false only for local development against localhost.
- Existing `NITO_SECURITY_ALLOWED_DOMAINS` server-side scope allowlist is always required.

## API surface

All under `/active-tests` and protected by operator auth:
create/list/get/update draft, submit, approve, reject, cancel, retest, proposal view, modules list, overview statistics, run, results, audit, and emergency-stop controls.

## Orchestrator integration

- Registered agent `nito-active-testing-001` with capabilities `active_testing` and `active_test_proposal`, using the same `register_*` and executor-registry pattern as the other NITO agents.
- Plans can include the `active_testing` action. Such plans still pass the existing plan approval gate before materialization and dispatch.
- The agent calls `ActiveTestEngine.propose_from_orchestrator`, which creates a `draft` test only. `submit_for_approval` defaults to `false`. An operator must explicitly submit the draft to `pending_approval` and then approve it through the existing endpoints.
- Proposal input is strict (`extra=forbid`): status, approval, principal, digest, and auto-run fields are rejected. The agent has no path to approve, reject, cancel, or run a test.
- The proposal's `created_by` / requester principal is `agent:nito-active-testing-001`, so the human approval record is always separate.

## AI advisory via the AI Provider Gateway

- All AI-assisted Active Testing text goes through `AIProviderGateway` with `task_type="active_testing"`. Provider and model stay configurable with the existing route pattern, for example `NITO_AI_ROUTE_ACTIVE_TESTING=ollama:model-name`. Cloud use still needs both `NITO_AI_CLOUD_ENABLED=true` and request-level `allow_cloud=true`.
- `NITO_ACTIVE_TESTING_AI_ENABLED` (default off) must also be true.
- Endpoints: `POST /active-tests/{test_id}/ai/rationale` (draft wording suggestions) and `POST /active-tests/{test_id}/ai/interpret` (explain stored results for human review).
- AI output is advisory text only. Callers return `advisory_only=true` and `state_changed=false`; the code never updates test status, approvals, hypothesis state, or verification records. On failure it returns `unavailable`.
- Stored response excerpts, headers, module details, and titles are passed through `redact_sensitive_text`; cookie and sensitive headers are replaced with `[REDACTED]` before the request is built. The Gateway also redacts for non-local providers.
- Each advisory call records an append-only `ai_advisory_requested` audit event without changing the test row.

## Dashboard

The Research navigation now includes an **Active Testing** page with overview statistics, proposal creation and review, approve/reject/run/cancel/retest controls, category filters, evidence viewer, execution history, audit trail, scope violation alerts, and emergency stop. All actions call the backend policy-enforced endpoints.

## Known limitations

- Default in-process HTTP transport was implemented and tested with injected transports; automated tests never use external network targets.
- TLS metadata is represented by HTTP HSTS policy checks; deeper TLS handshake inspection remains future work.
- Heavy Kali adapters and SQL injection/SSRF/CSRF active probes are intentionally not implemented in this initial conservative release.
- The dashboard UI was compiled with TypeScript/Vite but not visually reviewed in a browser.
