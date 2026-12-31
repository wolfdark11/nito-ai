# Active Testing Design (Design Only)

Status: **design baseline**; the conservative Active Testing Engine stages 1-8 are implemented in `backend/app/active_testing/`, `backend/app/api/active_testing.py`, `frontend/src/ActiveTesting.tsx`, and documented in `docs/ACTIVE_TESTING_ENGINE.md`.

## Goal

Define a future, explicitly authorized active testing capability for NITO to check controlled categories such as XSS, SQL injection, CSRF, SSRF, and closely related web findings. Active testing must stay separate from the existing passive pipeline, preserve the hybrid AI architecture and AI Provider Gateway, and fit an operator workstation class machine (for example i5-11400, RX580 8GB, 16GB RAM, with Kali in VMware Workstation). All execution logic must run through bounded, auditable tool workers; AI models only propose and explain plans, never authorize or execute tests.

## Non-negotiable safety principles

1. **Default off.** Active testing is disabled in configuration and in CI. It requires an explicit operator opt-in, an approved plan, and per-run approval.
2. **No implicit target discovery.** Only targets already observed in an approved session may be tested, and only exact hosts, paths, and methods listed in the approved scope.
3. **Human approval gates cannot be delegated.** A model, imported report, or automated loop cannot approve a target, a test profile, or a payload class.
4. **Passive first.** Active tests require cited passive observations and a reviewed hypothesis. Active testing never starts from an unsubstantiated guess.
5. **Evidence over claims.** Results are recorded as observed request/response metadata and redacted excerpts. No automatic "confirmed vulnerability" label without deterministic evidence checks and operator review.
6. **Bounded by default.** Requests have timeouts, concurrency caps, per-host delays, total time budgets, payload length caps, and category-specific request limits.
7. **Fail closed.** Missing scope, missing approval, expired approval, changed scope, unknown action, unsupported profile, or ambiguous target stops the run before any packet leaves the process.

## Authorization model

- **Scope source of truth:** server-side configuration (`NITO_SECURITY_ALLOWED_DOMAINS` or a future signed engagement scope object). Caller input cannot widen scope.
- **Engagement record:** approved plan id, engagement id, operator principal, approved hosts, allowed paths/prefixes, excluded paths, allowed HTTP methods, allowed test categories, approved time window, request budget, and approval signature/audit entry.
- **Per-run approval:** one explicit operator approval for one bounded run. Changing scope, category, target, or budget invalidates the approval and requires a new one.
- **Dual control option:** for production or high-risk categories, require two distinct operator principals (requester and approver) with an audit record.
- **Expiry and revocation:** approvals expire after the time window or when the plan/session is revoked. The worker re-checks the approval before every request batch.
- **No credential use:** no authentication cookies or user credentials are accepted unless a future separate design defines a scoped test account. Initial design is unauthenticated-only.

## Scope enforcement

Every request must pass a single server-side policy check immediately before dispatch:

- Scheme `http` or `https` only; no embedded credentials, no fragments, no non-default ports unless explicitly approved.
- Exact host allowlist from the server; DNS re-resolution pinned to the evaluated address list to reduce rebinding risk; redirects disabled or re-validated with the same policy.
- Path allowlist/prefixes with normalized path comparison; reject path traversal and encoded ambiguity.
- Method allowlist per target; default `GET`/`HEAD` only, `POST` only for explicitly approved form targets.
- For SSRF checks: outbound destinations restricted to approved hosts and explicitly approved internal test endpoints; metadata addresses, link-local ranges, loopback, and cloud metadata endpoints are denied by default unless a dedicated lab approval names the exact test endpoint. The worker must not follow redirects to denied networks and must not use DNS tricks to bypass denial rules.
- For CSRF checks: only verify token/Origin enforcement on an approved form action using harmless state or a dedicated non-destructive test endpoint; never change real user data or state that cannot be reversed.
- For XSS and SQL injection checks: use minimal canary markers and timing/error/differential observations; do not dump data, do not write files, do not execute OS commands, and do not use destructive or denial-of-service payloads.
- Rate limits and per-host delay reuse the existing host throttle; caps scale with run budget and operator hardware.

## Human approval workflow

1. Operator reviews passive hypotheses, citations, and confidence in the Stage 9 dashboard.
2. Operator requests an active test draft for one hypothesis and one category profile.
3. System produces a dry-run plan: target URLs, methods, parameter locations, number of requests, canary markers, stop conditions, and expected evidence. No request is sent.
4. Operator approves the dry-run plan explicitly. The approval stores a digest of the plan; any edit requires re-approval.
5. A bounded worker executes the approved plan step by step, checking approval, scope, time, and request budget before each step.
6. Results return as provenance-tagged evidence (`observed` for request/response metadata, with raw payloads and secrets redacted). Verification runs independently from the rule that proposed the test.
7. Loop stops on budget exhaustion, scope mismatch, approval revocation, unexpected error rate, target instability, or any forbidden destination attempt.
8. Operator reviews results and decides status. The system never auto-promotes a hypothesis to verified without deterministic evidence and operator confirmation.

## Category profiles (initial conservative set)

| Category | Minimal check | Hard limits | Stop conditions |
| --- | --- | --- | --- |
| Reflected XSS | Send one unique benign canary string in one approved parameter; check whether the exact canary appears unescaped in HTML context. | One parameter, one request per parameter, small requests, no script execution. | Canary appears in a dangerous executable context not clearly escaped; do not escalate. |
| SQL injection | Compare baseline with one boolean/timing-neutral syntax probe marker using a benign canary in one parameter; look for deterministic error signature or safe differential only. | No stacked queries, no time-based sleep payloads beyond a small bounded cap, no data extraction. | Error responses indicate database error or behavior diverges; stop and record evidence, do not extract data. |
| CSRF | Check whether the approved form action accepts a request without a valid anti-CSRF token and with mismatched or missing Origin. | Only dedicated approved action; no real state change; use read-only or reversible canary action; one request per check. | Any state change cannot be confirmed reversible; stop before request. |
| SSRF | Request an approved URL parameter with canary URLs pointing only to explicitly approved in-scope test endpoints; verify callback to a local controlled listener if approved. | Denied networks enforced at socket/network layer; no cloud metadata, no localhost/link-local unless explicitly approved lab target; no redirects to denied hosts. | Any denied destination requested; immediate abort and audit log. |
| Open redirect and path handling | Send benign canary URL in approved parameter; check redirect Location handling with redirects disabled. | One request per parameter; no off-scope following. | Off-scope redirect candidate. |
| Access control smoke (non-destructive) | Compare response metadata for an approved object with and without the approved test identity only if a later design adds test accounts. | Out of scope for initial version. | Always stop in this design. |

## Architecture

- **Active Testing Policy Gate:** validates engagement, scope, approval digest, category profile, budget, and consent before returning an execution permit.
- **Dry-run planner:** deterministic plan builder plus optional AI explanation through the existing AI Provider Gateway. The AI layer has no network tools and cannot approve or execute.
- **Bounded worker:** server-side executor with explicit per-category adapters, no shell, no arbitrary payload templates from callers, fixed canary generation, and strict parsing. Optional Kali adapter only receives a bounded task manifest and returns artifacts; it cannot widen scope.
- **Independent verifier:** category-specific deterministic predicates operating on stored evidence, separate from planner rules. AI may summarize but cannot verify.
- **Evidence store:** reuse Investigation Memory; add active-run observations with redacted request/response metadata, plan digest, approval principal, timestamp, and permit id. Never store raw secrets or full payload blobs.
- **Dashboard:** Stage 10 views for dry-run approval, active run progress, stop controls, evidence review, and audit trail. Reuse Stage 9 findings and verification views.

## Data model sketch (future migration, not implemented)

- `active_test_engagements`: engagement id, plan id, session id, approved scope digest, categories, budget, window, created_by.
- `active_test_approvals`: approval id, plan digest, principal, approved_at, expires_at, revoked_at.
- `active_test_runs`: run id, engagement id, hypothesis id, status, permit id, counters, stop_reason, timestamps.
- `active_test_requests`: request id, run id, target, method, category, canary digest, redacted response metadata, outcome.
- Existing observations/evidence link active request records for citation.

## Safety gates and failure behavior

- Pre-flight: scope check, approval digest match, category enabled, budget > 0, time window active, target reachable only after permit, worker ready.
- Per-request: re-check permit nonce, scope, budget, delay guard, destination denial list, payload template allowlist.
- Post-response: redact secrets, bound response size, classify deterministic outcome, stop if error rate or latency threshold is crossed.
- Kill switch: operator stop endpoint and global env flag disable future dispatch and mark running runs cancelled.
- Audit: append-only event log for permit creation, approval, each request metadata, stop reason, revocation. Logs exclude secrets and raw exploit strings.

## Hardware and performance constraints

- Worker and backend stay lightweight: no local LLM inference is required for active testing. Planning/explanation uses the existing AI Provider Gateway or deterministic templates.
- Target workstation budget (i5-11400, RX580 8GB, 16GB RAM, Kali in VMware Workstation) means low default concurrency (one active run per session, low parallel requests), small request limits per run, and bounded response storage.
- Heavy tools or Kali-side scanners are optional adapters with narrow task manifests, not the default path.

## Phased implementation proposal (after separate approval)

1. Policy gate, engagement/approval schema, dry-run planner, and tests with no network dispatch.
2. Fake local test target and one low-risk category (open redirect or reflected canary XSS) behind default-off flag with full approval and budget checks.
3. CSRF non-destructive check against a dedicated lab endpoint.
4. SQL injection differential/error-signature check with strict no-extraction limits.
5. SSRF check with network-layer deny rules and controlled local callback.
6. Dashboard approval and run control, audit export, and CI fixtures for every gate.

Any implementation beyond this document requires a new explicit task, separate branch/PR, tests with recorded fixtures only, and operator approval. This design intentionally does not include weaponized payloads, bypass techniques, or automatic exploitation.
