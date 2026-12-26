# Dashboard UI Validation

This record covers real-browser validation of the operator dashboard on
2026-12-26. The backend ran locally on port 8000 with a temporary SQLite
database, a temporary operator key, and the target scope `app.example.test`.
Seeded fixtures created one approved plan, one completed orchestration run with
two tasks, two stored browser observations, five hypotheses, and a specialist
critique.

Two dashboard configurations were tested in headless Chromium with Playwright:

1. **Same-origin local proxy** (`http://127.0.0.1:3000`, no
   `VITE_API_BASE_URL`): the Vite dev server proxies API routes to the backend.
2. **Separate origin** (`http://127.0.0.1:3001` with
   `VITE_API_BASE_URL=http://127.0.0.1:8000`), with backend
   `NITO_CORS_ORIGINS=http://127.0.0.1:3001`.

## Results

- Same-origin proxy mode: 33 browser checks passed after the fixes below.
- Separate-origin mode: 36 browser checks passed, including a direct
  cross-origin fetch with `Content-Type` and `X-Nito-Approval-Key` (200), and
  `Access-Control-Allow-Origin` matching the dashboard origin on every API
  response observed.
- CORS preflight checks with `curl` against the allowed origin returned 200
  with `Access-Control-Allow-Headers` containing both `Content-Type` and
  `X-Nito-Approval-Key`, and `Access-Control-Allow-Origin` set to the exact
  dashboard origin. A disallowed origin returned 400 without
  `Access-Control-Allow-Origin`. An authenticated invalid-key request still
  returned 401 with the allow-origin header.
- Authentication behavior: the auth screen renders with the configured API
  target; an invalid operator key is rejected with the 401 message from the
  server; a valid key makes the header report `API READY` only after
  `/health`, `/openapi.json`, and `/ready` succeed; disconnecting returns to
  the auth screen and clears the key field. The operator key was not present
  in `localStorage` or `sessionStorage`.
- Overview loaded summary metrics, recent activity, and agent performance
  with 200 responses.
- Plans loaded the saved plan and approval metadata, restored its saved
  session, run, task steps, and run status, and displayed the restored plan
  JSON editor.
- Research loaded the discovery map (Support Portal and Sign in pages),
  explored and unexplored paths, feature areas, hypotheses, research loop
  preview, hypothesis review, verification flags, and evidence provenance.
  `Step research loop` and `Generate hypotheses` returned 201 and showed
  notices; hypothesis review GETs returned 200.
- After clearing the expected 401 console entries from the deliberate wrong-key
  attempt, there were no browser console errors, uncaught page errors, or
  failed network requests.

## Problems found and fixed

- The Vite dev proxy did not include `/investigations`, so Research data
  requests returned 404 in the default same-origin local mode. Added the proxy
  entry and the contract test
  `backend/tests/test_frontend_proxy_contract.py`.
- Bare workflow and saved-plan buttons (`Resume workflow`, `Prepare execution
  session`, `Create orchestration run`, `Materialize pending tasks`) had no
  base button styling and appeared as browser-default grey buttons. Added
  scoped button styling in `frontend/src/operator-console.css` (imported from
  `main.tsx` after `styles.css`).
- Inside `.task-actions`, the `.primary` action inherited the red last-child
  style and full width. Scoped the red style to non-primary buttons and kept
  the primary action compact.
- On Research, the session ID and Kali task ID inputs shared a `.search`
  container with their buttons, causing the button to overlap the field.
  Styled those rows with `:has(>button.primary)` rules in
  `operator-console.css`.
- After restoring a saved plan, the `Plan JSON` textarea was outside
  `.task-form` and rendered tiny with default styles. Added panel-scoped
  textarea and label styling so the editor renders full width and themed.

## Environment note

The hosted preview browser (which uses its own session cookie at the preview
edge) could not call the dashboard API because the console intentionally sends
API requests with `credentials: "omit"`; the preview edge returned 403 before
requests reached the backend. The validation above therefore used local
Chromium against the local dev server. This is a preview-environment
limitation, not a dashboard or backend failure. The same requests were verified
directly and through the Vite proxy.

## Not covered

- Browsers other than Chromium (Firefox, Safari).
- Physical keyboard-only traversal and screen-reader review.
- Production hosting behind the separate-origin configuration.
