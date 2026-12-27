# Security, Reliability, and Recovery Review

## Scope

This review covers the integrated NITO AI backend and dashboard as of PR #137.
It is a code and test review, not a penetration test or a formal security
certification.

Reviewed areas:

- Operator authentication and failed-closed behavior.
- Server-side domain scope enforcement and target validation.
- Error sanitization, payload bounds, and secret redaction.
- CORS policy for separately hosted dashboards.
- Plan approval, persistence, materialization, and execution state transitions.
- Execution Engine concurrency, retry, timeout, shutdown, and restart recovery.
- Orchestration run continuation and failure handling.
- Investigation Memory evidence gate and research loop boundaries.
- AI provider gateway consent, routing, budget reservation, and redaction.
- Dashboard API exposure and key handling in the browser.

## Controls verified

- Every operator data and mutation endpoint uses the shared authentication
  dependency except `POST /orchestrator/plans/validate`, which only validates a
  bounded plan payload and returns dependency order without persisting or
  dispatching anything.
- Operator authentication fails closed when `NITO_APPROVAL_KEY` is shorter than
  32 ASCII bytes or `NITO_APPROVAL_PRINCIPAL` is blank, and compares keys with
  `hmac.compare_digest`.
- Scope is read from server environment (`NITO_SECURITY_ALLOWED_DOMAINS`).
  Exact-domain matching is required, IP literals and wildcards are rejected,
  and task inputs cannot override the allowlist. HTTPS agents resolve the host
  once, reject any non-public address, pin the validated IP for the connection,
  and re-validate redirect targets against the allowlist.
- Error text persisted to tasks and execution history is sanitized for common
  credential forms. JSON payloads are bounded by size, depth, item count, string
  length, and finite-number rules.
- Investigation Memory observations and evidence are scope-checked and redacted
  before storage. A hypothesis cannot move to `verified` without at least one
  supporting evidence item with `observed` provenance, and the research engines
  never change hypothesis status.
- AI gateway cloud routes require both server-side enablement and per-request
  consent. Messages are redacted before cloud calls, calls are bounded by
  timeouts, retries and fallbacks are bounded, and estimated-cost reservations
  are atomic within the process.
- The Execution Engine recovers after restart by failing interrupted `running`
  tasks with a sanitized reason, resetting agents to `idle`, and re-enqueueing
  persisted `queued` tasks. State transitions use SQLite `BEGIN IMMEDIATE`
  serialization.
- Plan approval records are immutable, require `authorization_confirmed: true`
  on the stored plan, and materialization requires an approved plan and a fresh
  ready run.
- The browser console keeps the operator key in React memory only, clears it
  after 15 minutes of inactivity, and sends it only as `X-Nito-Approval-Key`.

## Findings fixed in this change

### 1. Cross-origin dashboard JSON and mutation requests failed CORS preflight

The CORS middleware allowed only the `X-Nito-Approval-Key` header, but the
dashboard client sends `Content-Type: application/json` on every request. For a
separately hosted dashboard, browsers include both headers in the preflight
request for JSON POST calls, so the preflight was rejected with
`Disallowed CORS headers`. Fixed in `backend/app/core/cors.py` by allowing the
`Content-Type` header while keeping an explicit allowlist. Tests cover allowed
dashboard headers and rejection of unlisted headers, methods, and origins.

### 2. Dashboard operations documentation described the old read-only console

`docs/DASHBOARD_API.md` stated that CORS allowed only GET requests and that the
console did not expose plan approval, materialization, or run advancement. The
current dashboard includes those operator-triggered controls and uses
authenticated POST requests. The documentation now matches the code and
describes the remaining boundaries: no AI provider configuration writes, no
direct hypothesis status changes in the console, and cross-origin requests
still require a valid operator key without credentialed CORS.

### 3. Authentication contract tests omitted investigation, research, browser, and Kali routes

All of these routes already required authentication, but the contract test only
covered agents, tasks, orchestration, dashboard, and AI routes. The contract
test now checks the investigation router (including browser and research
endpoints mounted under it) and the Kali integration router.

## Known limitations and residual risks

- Authentication uses one shared operator key. There are no individual user
  accounts, roles, or per-action authorization. This is planned for the
  production-readiness phase.
- The AI usage ledger and budget reservations are process-local. With multiple
  backend workers or restarts, spend tracking can diverge; keep one backend
  worker when relying on estimated-spend ceilings.
- In-process locks in the execution coordinator and dispatcher serialize work
  inside one process. SQLite state transitions protect persisted state, but
  running more than one backend process against the same database is not tested
  or recommended.
- On restart, an in-flight task is marked failed. A persisted queued task is
  re-dispatched. An orchestration run with a failed active step must be advanced
  once to record the failure and close the run, or be retried through a new run.
- Live browser automation through Playwright is optional, disabled by default,
  and not installed in CI. The offline browser observation path and its scope
  checks are tested; the live session is not.
- The dashboard inactivity lock is client-side only. The backend does not
  expire an operator key or issue short-lived sessions.
- The optional AI-assisted report synthesis and research engines are
  deterministic and rule-based. No live LLM critique path is exercised in CI.
- `POST /orchestrator/plans/validate` is intentionally unauthenticated. It
  reveals no stored data and dispatches nothing, but it is reachable without a
  key; monitor it if the service is exposed to untrusted networks.

## Validation

- `python -m pytest tests/test_cors_config.py tests/test_api_auth_contract.py -q`
- `python -m pytest tests -q` (full backend suite)
- Existing controlled end-to-end test from PR #137 exercises the full local HTTP
  flow, including scope rejection, secret redaction, and the evidence gate.

## Recommended next steps

1. Add individual operator accounts with roles and audit identity.
2. Add structured server logs with request correlation IDs and health monitoring.
3. Add database backup/restore and migration versioning.
4. Add a live browser smoke check for the dashboard Research and Plans pages.
5. Revisit the process-local usage ledger only when a paid provider is enabled.
