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

## Full dashboard flow validation (follow-up)

A second headless Chromium run drove the dashboard from an empty temporary
database through the complete operator flow: 78 checks passed on
`http://127.0.0.1:3000` with the same-origin Vite proxy. The browser test
covered:

- Authentication: wrong key received 401 and showed the server message; valid
  key loaded Overview with `API READY`; the key stayed out of storage and the
  rendered page; reload and `Disconnect key` returned to the auth screen; a
  clock-controlled test confirmed operator activity extends the 15-minute idle
  deadline and 15 minutes of inactivity locks the session.
- Overview: metrics, activity, and agent performance loaded, and `Refresh data`
  reloaded dashboard queries without errors.
- Agents: all 7 registered agents, capabilities, and idle status appeared.
- Tasks: creating a task stayed disabled until the scope confirmation was
  checked. Configuration audit, report generation, and Kali offline evidence
  import tasks were created through the form, queued with confirmation, and
  completed; a pending task was cancelled; details and raw results rendered;
  the status filter worked.
- Plans: AI proposal without a configured provider returned the expected 503
  and a safe error message. A seeded pending plan was resumed, its JSON
  loaded, approval stayed disabled without a note, approval was recorded,
  and session preparation, run creation, task materialization, three
  advance actions, run refresh, and resuming the completed plan all worked
  with 200/201 responses.
- Execution Runs and AI Providers rendered the completed run and provider
  registry with no errors.
- Research: stored browser observations were seeded through the API because
  the dashboard has no observation form. The session loaded, site map and loop
  stage rendered, hypothesis generation created 5 hypotheses, review showed
  provenance and evidence, specialist critique recorded 2 critiques, the loop
  step returned an action, and a completed Kali task was linked as 1
  operator-supplied finding.
- Expected 401 responses from the wrong-key test and the expected 503 from the
  unavailable AI proposal were excluded; there were no other 4xx/5xx API
  responses, console errors, page errors, or failed network requests.

One additional UI problem was found and fixed during this run: the `Approval
note` input lives directly in a panel, not in the task form, and rendered
inline with a tiny width next to its label. Added panel-scoped input styling in
`operator-console.css` that excludes checkboxes and radio buttons so the plan
confirmation checkbox stays unchanged.

Observed limitations: `Generate AI proposal` could only be tested on its
failure path because no AI provider is configured and cloud AI is disabled;
plan creation was therefore seeded through the API before the UI workflow.
The Task details panel displays task metadata and execution results but does
not render the stored task input JSON.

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
