# Operator Dashboard API

The dashboard exposes authenticated, payload-minimized operational APIs. The summary endpoint is:

- `GET /dashboard/summary`

The response includes a UTC generation timestamp and aggregate counts for:

- Agents by runtime status.
- Tasks by lifecycle status.
- Orchestration plans by approval state.
- Orchestration runs by lifecycle status.
- Execution attempts by lifecycle status.
- Execution Engine runtime state, queue depth, configured worker count, and maximum worker count.

The endpoint does not return task inputs, execution results, credentials, asset
identifiers, or other per-record details. Use the dedicated authenticated
resource endpoints when detailed records are required.

The summary is computed from SQLite state at request time. It is intended for
operational visibility, not as a transactional snapshot across all tables.


## Dashboard orchestration runs

Authenticated `GET /dashboard/runs` returns a bounded page of run progress.
The `limit` parameter accepts 1 to 100 records (default 20), and `offset`
accepts 0 to 10,000 records (default 0). The endpoint includes run/session
IDs, lifecycle state, timestamps, step positions,
dependencies, task IDs, and step states. It deliberately omits persisted step
error details. The operator console uses this endpoint to display and resume approved runs without fetching full orchestration resources.

## Dashboard plan records

Authenticated `GET /dashboard/plans` returns a bounded page of plan metadata
and dependency structure. The `limit` parameter accepts 1 to 100 records
(default 50), and `offset` accepts 0 to 10,000 records (default 0). It includes
plan ID, goal, declared authorized scope, approval state, creation timestamp, latest prepared session ID, and step IDs/titles/actions/dependencies. It deliberately omits every step's input payload. The operator console uses this endpoint instead of the full `GET /orchestrator/plans` resource when rendering plan summaries.

## Dashboard task records

Authenticated `GET /dashboard/tasks` returns a bounded page of task metadata
for the operator console. It supports `limit` from 1 to 100, `offset`
from 0 to 10,000, and an optional lifecycle `status` filter. The response
contains task ID, title, assigned agent ID, status, lifecycle timestamps, and
an `orchestration_managed` flag. It deliberately excludes task inputs, results,
and error details;
the console should use this endpoint instead of the full `GET /tasks/`
resource when rendering task lists.

## Recent activity

Authenticated `GET /dashboard/recent-activity` returns a bounded page of
recent task and orchestration-run events. The `limit` parameter accepts 1 to
100 records (default 20), and `offset` accepts 0 to 10,000 records (default 0).
The optional `activity_type` parameter filters results to `task` or
`orchestration_run`. The optional `status` parameter filters by lifecycle
status: `pending`, `queued`, `ready`, `running`, `completed`, `failed`,
or `cancelled`. Optional `created_after` and `created_before` parameters
accept timezone-aware ISO 8601 timestamps and bound the creation-time window.
When both are supplied, `created_after` must not be later than
`created_before`. The optional `search` parameter performs a Unicode-aware, case-insensitive
substring search across the activity label and resource ID, with a maximum
length of 100 characters. Results are ordered by creation time descending
with a stable resource-ID tie-breaker. Each item contains an event type, resource ID,
display label, current status, and creation timestamp. It does not expose task
inputs, results, or execution errors.

## Agent performance

Authenticated `GET /dashboard/agent-performance` returns aggregate execution
counts per registered agent, including completed, failed, and cancelled
attempts, completion ratio, and average duration when completed attempts are
available. The endpoint supports `limit` from 1 to 100 and `offset` from 0 to
10,000. It does not return task inputs, execution results, or error messages.


## New Investigation setup endpoints

The New Investigation page uses three authenticated backend endpoints in addition to the existing orchestration and investigation APIs:

- `POST /investigations/scope/preflight` — read-only target normalization and allowlist check; advisory only, no network access, no persistence. The Policy Gate remains authoritative.
- `GET /investigations/capabilities` — dynamic capability catalog: scope state, feature flags, active-testing module IDs, AI provider availability (names/kinds/models/enabled only, no secrets), investigation type statuses, and workflow options with reasons.
- `POST /investigations/sessions/{session_id}/imports/web-application-audit` — imports bounded, allowlisted, redacted response-header metadata from a completed, session-owned web application audit task as one page observation. Cookie, authorization, and body content are never stored.

See `docs/NEW_INVESTIGATION_UI.md` for the workflow and safety properties.

## Operator web console

The React operator dashboard consumes authenticated endpoints for operational data and controlled task lifecycle actions, plus the public `/health`, `/ready`, and `/openapi.json` endpoints for liveness, dependency readiness, and version metadata. The header reports the API as ready only when `/health` and `/openapi.json` succeed and `/ready` returns success; a reachable but unready backend is distinguished from an unreachable API:

- `GET /dashboard/summary`, `/dashboard/tasks`, `/dashboard/plans`, `/dashboard/runs`, `/dashboard/reports`, `/dashboard/recent-activity`, and `/dashboard/agent-performance`.
- `GET /api/agents/` for agent metadata.
- `GET /ai/providers` and `/ai/usage`; plan and run lists use their payload-minimized dashboard endpoints.

State-changing operator actions use these authenticated endpoints:

- `POST /tasks/`, `POST /tasks/{task_id}/queue`, `POST /tasks/{task_id}/cancel`, and `POST /tasks/{task_id}/retry`.
- `PATCH /api/agents/{agent_id}/status` for idle/disabled transitions only.
- `POST /orchestrator/plans/validate` and `POST /orchestrator/plans`.
- `POST /orchestrator/plans/{plan_id}/approve` and `POST /orchestrator/plans/{plan_id}/sessions`.
- `POST /orchestrator/sessions/{session_id}/runs`, `POST /orchestrator/runs/{run_id}/materialize`, and `POST /orchestrator/runs/{run_id}/advance`.

The browser console supports creating pending tasks with a registered, non-disabled agent and an explicit authorization/scope confirmation. The task list identifies orchestration-managed tasks so the generic retry control is not offered for those records; they must be retried through a new approved plan run. Queueing a pending task starts execution and therefore requires a separate browser confirmation; cancellation is available only before execution begins. Failed or cancelled non-orchestration tasks can be retried as a new pending task. Operators can enable or disable idle agents; running status remains execution-engine-managed, and disabling an agent does not interrupt work already running. Queued tasks assigned to an agent that is disabled before dequeue fail closed rather than executing. The Plans page supports generating an AI plan proposal with cloud use disabled, reviewing and editing the proposal JSON, explicitly confirming authorization, saving the plan, recording human approval with an audit note, preparing a session, creating a run, materializing pending tasks, advancing one orchestration step at a time, and restoring a saved plan with its latest session and run. Each state-changing orchestration action requires a separate confirmation. Materialization creates pending tasks only; it does not queue them. Each advance can dispatch at most one dependency-ready task. The Execution Runs page also exposes materialization and stepwise advancement for existing runs. The latest session reference and bounded run history let operators resume after a page reload. The Research page shows the discovery map, hypotheses, evidence provenance, verification summary, and research loop preview, and provides explicit actions to generate hypotheses, run specialist critique, step the research loop, and link a completed Kali import task. The selected agent remains responsible for enforcing its server-configured target scope, and task-supplied scope overrides are rejected by the scoped security agents. The plan's declared scope is still an operator assertion, not proof of asset ownership; operators must configure `NITO_SECURITY_ALLOWED_DOMAINS` only with domains they own or are explicitly authorized to assess. AI provider configuration writes and direct hypothesis status changes are not exposed in the console; verification uses the Investigation Memory evidence gate through the API. The Reports page reads completed Report Generation tasks through the authenticated `/dashboard/reports` endpoint. Report responses are bounded, limited to the report-generation agent, and redact common credential patterns; raw task inputs, raw results, metadata, and errors are never returned. Redaction is best-effort, and the report body is rendered as escaped text, not HTML. The dashboard does not support arbitrary executable agent registration or run cancellation. The operator key is held in React memory only; disconnect or 15 minutes of inactivity clears the React Query cache and the key draft. The console provides an explicit refresh action and loads recent run progress through one bounded dashboard request.


## Local dashboard development

Run the backend on `127.0.0.1:8000` with the operator key and allowed scope
environment variables, then run the Vite dev server from `frontend/` (default
`http://127.0.0.1:5173`). With `VITE_API_BASE_URL` unset, the console uses the
same origin and Vite proxies `/api`, `/ai`, `/tasks`, `/dashboard`,
`/orchestrator`, `/investigations`, `/openapi.json`, `/health`, and `/ready` to
the backend. `backend/tests/test_frontend_proxy_contract.py` verifies that every
API prefix used by the dashboard is present in the Vite proxy list.

To develop against a separate origin, start Vite with
`VITE_API_BASE_URL=http://127.0.0.1:8000` and add the exact frontend origin to
`NITO_CORS_ORIGINS` on the backend. Because requests include the custom
`X-Nito-Approval-Key` header and JSON content type, the browser performs a CORS
preflight; the backend allows `Content-Type` and `X-Nito-Approval-Key`.

See `docs/DASHBOARD_UI_VALIDATION.md` for the real-browser validation record.

## Cross-origin dashboard deployments

For a separately hosted dashboard, configure the backend environment variable
`NITO_CORS_ORIGINS` as a comma-separated allowlist of exact frontend origins,
for example `https://dashboard.example.com`. The backend rejects wildcard
origins, URL paths, credentials, and non-loopback plain HTTP origins. When the
allowlist is empty, cross-origin browser access remains disabled. The CORS
policy permits credential-free GET, POST, and PATCH requests and only the
`X-Nito-Approval-Key` and `Content-Type` headers. DELETE, PUT, wildcard origins,
and unconfigured origins remain disallowed. Cross-origin calls still require a
valid operator key; requests without one fail with 401.
