# End-to-End Walkthrough: NITO against OWASP Juice Shop

This document gives exact steps to run the whole NITO platform against a
safe local target (OWASP Juice Shop) and shows what each step produces.

For the dashboard-driven passive workflow, see
`docs/NEW_INVESTIGATION_UI.md`. The New Investigation page requires an HTTPS
target on port 443; local HTTP targets still use the runbook below.
Juice Shop is the only target used. Never point any of this at a real
external site.

## 0. Can this run in the development sandbox?

No. This sandbox has no Docker and no Playwright. The backend and the
active-testing HTTP executor run fine here, but the autonomous Browser
Research crawler needs Playwright, which is not installed. Juice Shop
itself needs Docker, which is also not installed here. Treat this
document as a runbook for the owner to execute on their own machine.

What was verified in this sandbox (partial run, trivial local target):

- Backend starts and reports ready.
- Plan create / approve / session preparation works.
- Offline browser observation submission works.
- Legacy hypothesis generation works (4 hypotheses from a page with a
  form).
- Passive analysis works and produces cited hypotheses when response
  headers are present (6 hypotheses from a page with headers).
- Active test (security_headers module) runs end to end through draft ->
  pending_approval -> approved -> running -> completed, and returns a
  verified result with evidence and an audit trail.

Section 7 lists the gaps found.

## 1. Start the local test target (owner runs this)

Prerequisites: Docker installed and running.

```bash
cd /path/to/nito-ai
docker compose -f docker-compose.test-target.yml up -d
docker compose -f docker-compose.test-target.yml ps
```

Juice Shop is then reachable at:

- `http://127.0.0.1:3000` (direct browsing)
- `http://127.0.0.1:80` (used by NITO; see section 2)

Stop it when done:

```bash
docker compose -f docker-compose.test-target.yml down
```

Both ports are bound to `127.0.0.1` only. Nothing leaves your machine.

## 2. Configure NITO scope for the target

NITO refuses any host that is not in `NITO_SECURITY_ALLOWED_DOMAINS`.
`localhost` is not accepted (it is not a fully qualified domain name), so
use a domain that resolves to 127.0.0.1.

Add this line to `/etc/hosts` (Linux/macOS) or
`C:\Windows\System32\drivers\etc\hosts` (Windows):

```
127.0.0.1 juice-shop.local
```

Create `backend/.env` from `backend/.env.example` and set at least:

```
NITO_APPROVAL_KEY=<at least 32 random ASCII bytes>
NITO_APPROVAL_PRINCIPAL=local-operator
NITO_SECURITY_ALLOWED_DOMAINS=juice-shop.local
NITO_ACTIVE_TESTING_ENABLED=true
NITO_DNS_PINNING_ENABLED=false
NITO_AI_CLOUD_ENABLED=false
NITO_AI_REPORTING_ENABLED=false
```

Do not set `NITO_BROWSER_AUTOMATION_ENABLED` yet (section 4).

Start the backend:

```bash
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Check readiness:

```bash
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/ready
```

Both must return success. Without a valid `NITO_APPROVAL_KEY` (>= 32
bytes) `/ready` returns 503.

All requests below use the header `X-Nito-Approval-Key: <your key>`.

## 3. Create an investigation session

Sessions are created through the plan flow. Create and approve a plan,
then prepare a session:

```bash
# Create plan
curl -s -X POST http://127.0.0.1:8000/orchestrator/plans \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{
    "plan_id": "juice-plan-01",
    "goal": "Juice Shop local investigation",
    "authorized_scope": "juice-shop.local local only",
    "authorization_confirmed": true,
    "steps": [
      {"id": "cfg", "title": "Configuration review", "action": "configuration_audit",
       "input": {"target": "juice-shop.local", "settings": {"debug_mode": true}}}
    ]
  }'

# Approve (note must be at least 10 characters)
curl -s -X POST http://127.0.0.1:8000/orchestrator/plans/juice-plan-01/approve \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"authorization_confirmed": true, "approval_note": "Approved for local Juice Shop scope."}'

# Prepare session
curl -s -X POST http://127.0.0.1:8000/orchestrator/plans/juice-plan-01/sessions \
  -H "X-Nito-Approval-Key: $KEY"
```

Save the `session_id` from the last response. Use it as `$SID` below.

## 4. Browser Research Engine crawl

The autonomous crawler needs Playwright and the opt-in flag:

```bash
cd backend
pip install playwright
playwright install chromium
```

Set in `.env`:

```
NITO_BROWSER_AUTOMATION_ENABLED=true
```

Restart the backend, then start a crawl:

```bash
curl -s -X POST http://127.0.0.1:8000/investigations/sessions/$SID/browser/sessions \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{
    "url": "http://juice-shop.local/",
    "policy": {"max_pages": 20, "max_depth": 2, "min_request_delay_ms": 400}
  }'
```

The response includes `browser_session_id`. The crawl runs synchronously and
returns the completed status. Read the visit log:

```bash
curl -s http://127.0.0.1:8000/investigations/sessions/$SID/browser/sessions/$BSID \
  -H "X-Nito-Approval-Key: $KEY"
```

The response contains `visited_pages` (each with URL, title, checks such as
`security_headers`, `forms_inventory`, `upload_fields`, `auth_forms`,
`links_inventory`) and `skipped_urls` (out-of-scope or failed fetches).

Offline alternative (no Playwright): submit one HTML document at a time:

```bash
curl -s -X POST http://127.0.0.1:8000/investigations/sessions/$SID/browser/observations \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"url": "http://juice-shop.local/", "html": "<html>...</html>"}'
```

Optional: pass the response headers captured by the crawler so that
passive header/CORS analysis can run on offline submissions too:

```bash
curl -s -X POST http://127.0.0.1:8000/investigations/sessions/$SID/browser/observations \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{
    "url": "http://juice-shop.local/",
    "html": "<html>...</html>",
    "headers": {
      "content-type": "text/html; charset=utf-8",
      "server": "nginx/1.18.0",
      "x-frame-options": "DENY"
    }
  }'
```

Sensitive headers (`cookie`, `authorization`, `set-cookie`) are dropped
before persistence, and allowlisted values are redacted. See section 8.

## 5. Passive Hypothesis Engine

Run passive analysis on the stored observations:

```bash
curl -s -X POST http://127.0.0.1:8000/investigations/sessions/$SID/passive-analysis \
  -H "X-Nito-Approval-Key: $KEY"
```

Response fields: `created` (list of hypotheses), `skipped_duplicates`,
`verified_count`, `rejected_count`, `needs_evidence_count`.

Each hypothesis has `title` (starts with "Possible"), `rule_id`, `status`,
and citations. Example observed in testing (target returning no security
headers):

- `Possible missing Content-Security-Policy header at http://...`
  (rule `headers.missing_csp`, status `verified`)
- `Possible missing X-Frame-Options header at http://...`
  (rule `headers.missing_xfo`, status `verified`)
- `Possible version information in server header at http://...`
  (rule `disclosure.version_header`, status `verified`)

Read one hypothesis with its evidence:

```bash
curl -s http://127.0.0.1:8000/investigations/hypotheses/$HYP_ID \
  -H "X-Nito-Approval-Key: $KEY"
```

Re-run verification independently:

```bash
curl -s -X POST http://127.0.0.1:8000/investigations/hypotheses/$HYP_ID/verify \
  -H "X-Nito-Approval-Key: $KEY"
```

Note: passive header hypotheses need response headers in the stored
observation. Offline submissions also carry headers when provided, so
header/CORS hypotheses work offline too. Headers are validated (count,
name format, value length, no control characters) and filtered through
`build_header_snapshot`, which keeps an allowlist and redacts secrets.

## 6. Active Test (security headers module)

Active tests go through the full approval workflow. Never bypass it.

Create a draft:

```bash
curl -s -X POST http://127.0.0.1:8000/active-tests \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{
    "session_id": "'$SID'",
    "hypothesis_id": "'$HYP_ID'",
    "category": "security_headers",
    "title": "Check security headers on Juice Shop",
    "purpose": "Observe which security headers the target returns.",
    "expected_impact": "No state change; read-only GET.",
    "target_url": "http://juice-shop.local/"
  }'
```

The response is a draft with `test_id`. The hypothesis must belong to the
same session or the call returns 404.

Submit to pending_approval:

```bash
curl -s -X POST http://127.0.0.1:8000/active-tests/$TEST_ID/submit \
  -H "X-Nito-Approval-Key: $KEY"
```

Approve (human operator action):

```bash
curl -s -X POST http://127.0.0.1:8000/active-tests/$TEST_ID/approve \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"note": "Approved for local Juice Shop scope."}'
```

Run:

```bash
curl -s -X POST http://127.0.0.1:8000/active-tests/$TEST_ID/run \
  -H "X-Nito-Approval-Key: $KEY"
```

Read results and audit:

```bash
curl -s http://127.0.0.1:8000/active-tests/$TEST_ID/results \
  -H "X-Nito-Approval-Key: $KEY"

curl -s http://127.0.0.1:8000/active-tests/$TEST_ID/audit \
  -H "X-Nito-Approval-Key: $KEY"
```

Observed result (trivial target, security_headers module):

- `status_code`: 200
- `outcome`: `response_received`
- `detection_status`: `detected`, `confidence`: 60,
  `verification_status`: `verified`
- `module_details.summary`:
  "Missing security header(s): content-security-policy,
  x-content-type-options, x-frame-options, referrer-policy,
  permissions-policy."
- The observation and evidence records are stored in Investigation Memory.
- The audit trail contains 15 entries (definition, approval, request,
  result, verification).

Other non-destructive modules available (from `GET /active-tests/modules`):
`cors_misconfiguration`, `information_disclosure`, `open_redirect`,
`csrf_configuration`, `cookie_security`, `tls_configuration`,
`reflected_xss_indicator`, `api_security_configuration`,
`authz_observation`. Only GET/HEAD are allowed. No SQLi, SSRF, or CSRF
active probes exist.

## 7. Report

There is no single "generate report from session" endpoint. The report
generation agent (`nito-report-generation-001`) takes structured findings
as task input. Two paths:

Path A - through the orchestrator (recommended, matches the controlled
test):

Create a plan with a `report_generation` step whose input includes
`target` and `findings` (and optionally `dependency_results` pointing at
a prior `configuration_audit` or active-testing step). Approve, prepare
session, run. The report markdown is in the task result output
(`report_markdown`).

Path B - directly via the task API:

```bash
# Create task (agent_id nito-report-generation-001)
curl -s -X POST http://127.0.0.1:8000/tasks \
  -H "X-Nito-Approval-Key: $KEY" -H "Content-Type: application/json" \
  -d '{
    "agent_id": "nito-report-generation-001",
    "input": {"target": "juice-shop.local", "findings": []}
  }'
# Queue and wait for completion, then read the task result.
```

AI synthesis stays off unless `NITO_AI_REPORTING_ENABLED=true` and
`NITO_AI_CLOUD_ENABLED=true` plus request `allow_cloud=true`.

## 8. Gaps found (surface, do not gloss over)

1. No Docker in this sandbox; no Playwright. The autonomous Browser
   Research crawler cannot run here. The owner must install both. The
   offline document submission path works but is manual.

2. NITO scope rejects non-default ports. `normalize_scoped_url` allows
   only ports 80, 443, or none. Juice Shop's default port 3000 is
   rejected. The compose file exposes 80 as well, but the owner must
   keep the target on a default port. This is a real limitation for
   testing any service on a non-standard port.

3. `localhost` is not a valid scope domain (needs >= 2 DNS labels). The
   owner must add a hosts entry such as `juice-shop.local`. Easy to miss.

4. (Closed) Offline browser observation submission now accepts an
   optional `headers` field on `DocumentSubmission`. Headers are validated
   (count, name length, value length, name format, and control characters)
   and redacted via `build_header_snapshot` before persistence. Passive
   header/CORS hypotheses can now be produced from offline submissions.
   Covered by `tests/test_browser_observations_headers_http.py` (8 tests).

5. Passive analysis returns zero hypotheses for a clean page without
   headers and without secrets/debug markers. A clean Juice Shop page
   may yield nothing. The owner should not read "0 hypotheses" as a
   failure of the engine, but it does limit the demo value.

6. There is no endpoint to generate a report directly from an
   investigation session. Findings must be assembled manually or chained
   through the orchestrator. The controlled test shows the chaining
   pattern.

7. Investigation sessions are only created via approved plans. There is
   no standalone "create session" endpoint. This adds friction for a
   quick manual run.

8. DNS pinning is now default-on (PR #165): the policy gate resolves
   each target host and denies private, loopback, link-local, multicast,
   reserved and cloud-metadata addresses, closing DNS-rebinding bypasses.
   For local targets that resolve to 127.0.0.1 (such as juice-shop.local)
   you must set `NITO_DNS_PINNING_ENABLED=false` in `.env`, as shown
   above. Never disable it in production.

9. (Closed) The HTTP offline submission path accepts a `headers` field on
   `DocumentSubmission` (validated and redacted). The HTTP test module
   exercises header/CORS hypothesis generation, missing-header backward
   compatibility, malformed/oversized rejection, control-character
   rejection, and sensitive-value redaction through the real HTTP API.

10. AI features default off (`NITO_AI_REPORTING_ENABLED=false`,
   `NITO_ACTIVE_TESTING_AI_ENABLED` unset, `NITO_AI_CLOUD_ENABLED=false`).
   Advisory endpoints return `unavailable` in that state. This is
   expected and safe, but the owner should not expect AI text in a
   default run.

11. The dashboard UI was compiled but not visually reviewed in a browser
    (per project notes). The API paths in this document are the reliable
    surface.

## 9. Cleanup

```bash
docker compose -f docker-compose.test-target.yml down
# Remove the hosts entry if you no longer want it.
# Delete backend/.env if it contains real keys.
```
