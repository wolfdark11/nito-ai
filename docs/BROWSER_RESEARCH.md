# Browser Research Adapter

## Purpose

The browser research adapter turns a page document into scoped observations in Investigation Memory. It captures page structure only: URL, title, headings, links, forms, and field names and types.

It does not store field values, scripts, credentials, cookies, or response bodies. It does not collect data by itself.

The optional autonomous explorer follows in-scope links, navigation links, and form action endpoints across multiple pages. It never submits forms, never fills fields, and records every page it visited and every passive check it performed.

Passive capture also stores a bounded, redacted response snapshot for Stage 4 rules: allowlisted response headers (never `Set-Cookie` or `Authorization`), an optional recorded request Origin, optional TLS details, and masked secret/debug pattern findings. Raw page text and raw secret values are not stored. See `docs/PASSIVE_HYPOTHESIS_ENGINE.md`.

## Scope rules

Every URL passes `normalize_scoped_url` before any processing and again immediately before every request:

- Scheme must be `http` or `https`.
- The URL must not contain embedded credentials.
- Only default ports (`80`, `443`, or none) are accepted.
- The host must be a fully qualified domain name and must exist in `NITO_SECURITY_ALLOWED_DOMAINS` (server configuration only, never caller input). Missing or invalid scope fails closed.
- Fragments are removed.

Redirect targets are validated too. Out-of-scope or invalid candidates are skipped, logged, and never fetched. Out-of-scope targets return HTTP 403 and store nothing.

## Offline submission API

All endpoints require the operator header `X-Nito-Approval-Key`.

| Method and path | Purpose |
| --- | --- |
| `GET /investigations/browser/status` | Report whether live browser automation is enabled |
| `POST /investigations/sessions/{session_id}/browser/observations` | Store page structure from one HTML document |

Request body:

```json
{
  "url": "https://app.example.test/support",
  "html": "<html>...</html>"
}
```

Limits:

- URL: 2,048 characters.
- HTML: 512 KiB.
- Stored links: 50 (each up to 512 characters).
- Stored forms: 25, with up to 40 fields each.
- Stored headings: 10.

Each submission creates one `page` observation and one `form` observation per form. Summaries and structured data pass through the Investigation Memory redaction and payload validation rules.

Error codes: 404 unknown session, 403 scope violation, 400 invalid document, 422 invalid request body.

## Autonomous exploration sessions

| Method and path | Purpose |
| --- | --- |
| `POST /investigations/sessions/{session_id}/browser/sessions` | Start an exploration session |
| `GET /investigations/sessions/{session_id}/browser/sessions/{browser_session_id}` | Read persisted status, visit log and check log |
| `POST /investigations/sessions/{session_id}/browser/sessions/{browser_session_id}/stop` | Stop the crawl between requests |
| `POST /investigations/sessions/{session_id}/browser/sessions/{browser_session_id}/resume` | Resume a stopped or interrupted crawl |

Start body:

```json
{
  "url": "https://app.example.test/",
  "policy": {
    "max_pages": 20,
    "max_depth": 2,
    "per_page_timeout_ms": 15000,
    "total_timeout_ms": 120000,
    "min_request_delay_ms": 400
  }
}
```

`CrawlPolicy` limits:

- `max_pages`: 1–100 (default 20).
- `max_depth`: 0–5 (default 2).
- `per_page_timeout_ms`: 1,000–60,000 (default 15,000).
- `total_timeout_ms`: 1,000–600,000 (default 120,000).
- `min_request_delay_ms`: 0–60,000 (default **400**). This is the minimum delay between requests **to the same host**, tracked per host in the shared `browser_host_throttle` table (`host`, `last_request_at`), not only per session. Concurrent sessions against the same host are serialized by a per-host lock and share the last request time, so their combined request rate still respects the delay. The crawler waits for this delay before each request and stops with `timed_out` before exceeding the total time budget.

Exploration behavior:

- Breadth-first crawl starting at the validated start URL.
- Candidates come from observed links, navigation links, and form action URLs discovered on each page (no fixed example list).
- Form actions are recorded as candidates only; the crawler never submits a form or sends field values. Live contexts disable JavaScript.
- Every page gets passive structural checks, recorded with the page observation and in the session status:
  - `security_headers` (`security_misconfiguration`): presence of common security headers from response metadata, when available.
  - `forms_inventory` (`input_validation`): form count and field types.
  - `upload_fields` (`file_handling`): file input fields.
  - `auth_forms` (`authentication`): password fields.
  - `links_inventory` (`discovery`): observed http(s) links.
- Checks record observations only. Stage 3b does not submit marker payloads and never labels a finding a confirmed vulnerability. Stage 4 passive hypotheses are described in `docs/PASSIVE_HYPOTHESIS_ENGINE.md`.
- Fetch failures, timeouts, out-of-scope links, and out-of-scope redirects are logged in `skipped_urls` with bounded reasons.
- Session state (visited pages, check log, frontier, skipped log, timestamps, last request time) is persisted in SQLite, so a stopped or interrupted session can resume without duplicate visits and keeps the request delay across a restart.

## Optional live browser session

`PlaywrightDocumentFetcher` and `PlaywrightBrowserSession` add a live browser path, but it is off by default:

- It refuses to run unless `NITO_BROWSER_AUTOMATION_ENABLED=true`.
- Playwright is imported only inside the session, so the backend starts without it.
- JavaScript is disabled in the browser context.
- Every request, including subresources, is checked against the configured domain allowlist inside a Playwright route handler; out-of-scope requests are aborted before they leave the process.
- The page HTML is then passed through the same offline extraction path. Final URLs after redirects are re-validated before anything is stored.

No test opens a live browser or contacts a target. Automated tests use local recorded HTML fixtures in `backend/tests/fixtures/browser/` and `backend/tests/fixtures/passive/` through `FixtureDocumentFetcher`, which never opens a network connection.

## Limitations

- The adapter records page structure and passive checks only. It does not judge security relevance, submit payloads, or create hypotheses.
- It does not authenticate to applications or fill forms.
- The offline API trusts the submitted HTML document; the caller is responsible for obtaining it from an authorized target.
- The optional live adapter is a guarded single-browser context wrapper with no retry policy beyond skipping failed pages.
