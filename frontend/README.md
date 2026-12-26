# NITO AI Dashboard

React + TypeScript operator dashboard for the NITO FastAPI backend.

## Setup (PowerShell)

```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```

Open http://127.0.0.1:5173. Set VITE_API_BASE_URL in .env if needed.

## Dashboard behavior
- Use **Refresh data** in the top bar to invalidate and reload the current dashboard queries.
- The header checks `/health` and OpenAPI metadata, and separately checks `/ready` so a reachable but unready backend is not reported as ready. These checks refresh every 30 seconds and when the window regains focus.
- Task tables use a dedicated metadata-only endpoint; task inputs, execution results, and error details are not downloaded into the dashboard.
- Plan summaries use a dedicated endpoint that omits step input payloads while retaining dependency and approval metadata.
- Run history uses one bounded endpoint and omits persisted step error details from dashboard responses.
- The disconnect control remains available on desktop and mobile layouts.
- The operator session automatically locks after 15 minutes without pointer, keyboard, touch, or scroll activity. Returning to a backgrounded tab re-checks the original deadline, so timer throttling cannot extend an expired session. The key and query cache are cleared.
- The dashboard does not request remote web fonts; it uses system font stacks.

## Security
- Operator key stays in React memory only. It is not persisted to localStorage, sessionStorage, cookies, or URLs. Reloading clears it. Authenticated requests disable browser HTTP caching and omit ambient browser credentials.
- A configured remote API origin must use HTTPS; plain HTTP is accepted only for loopback development hosts. Invalid origins are rejected before the operator key can be sent. For a separately hosted dashboard, the backend must also allowlist the exact frontend origin in `NITO_CORS_ORIGINS`; its CORS policy permits GET and POST requests with only the operator-key header; browser ambient credentials remain disabled.
- Task controls create pending tasks and require explicit operator confirmation before queueing or cancelling.
- The Plans workspace can request a defensive AI proposal, lets the operator review/edit it, and requires explicit scope confirmation before persistence and approval. Session preparation, run creation, task materialization, and single-step advancement are separate manual actions.
- Cloud AI remains disabled for dashboard-generated proposals. The UI never grants report-processing or cloud-sharing consent on behalf of the operator.
- AI usage is process-local telemetry, not a billing ledger.

## Build

The production build runs strict TypeScript checking (`tsc --noEmit`) before creating the Vite bundle.

```powershell
npm run build
```