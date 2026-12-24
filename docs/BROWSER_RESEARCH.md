# Browser Research Adapter

## Purpose

The browser research adapter turns a page document into scoped observations in Investigation Memory. It captures page structure only: URL, title, headings, links, forms, and field names and types.

It does not store field values, scripts, credentials, cookies, or response bodies. It does not collect data by itself.

## Scope rules

Every URL passes `normalize_scoped_url` before any processing:

- Scheme must be `http` or `https`.
- The URL must not contain embedded credentials.
- Only default ports (`80`, `443`, or none) are accepted.
- The host must be a fully qualified domain name and must exist in `NITO_SECURITY_ALLOWED_DOMAINS`. Missing or invalid scope fails closed.
- Fragments are removed.

Out-of-scope targets return HTTP 403 and store nothing.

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

## Optional live browser session

`PlaywrightBrowserSession` adds a live browser path, but it is off by default:

- It refuses to run unless `NITO_BROWSER_AUTOMATION_ENABLED=true`.
- Playwright is imported only inside the session, so the backend starts without it.
- JavaScript is disabled in the browser context.
- Every request, including subresources, is checked against the configured domain allowlist inside a Playwright route handler; out-of-scope requests are aborted before they leave the process.
- The page HTML is then passed through the same offline extraction path.

No test opens a live browser or contacts a target. Automated tests use local HTML strings only.

## Limitations

- The adapter records page structure only. It does not judge security relevance and does not create hypotheses.
- It does not authenticate to applications or fill forms.
- The offline API trusts the submitted HTML document; the caller is responsible for obtaining it from an authorized target.
- The optional live adapter is a thin guard around Playwright. It has no retry, session persistence, or multi-page crawling yet.
