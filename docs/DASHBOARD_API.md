# Operator Dashboard API

The dashboard exposes an authenticated read-only summary endpoint:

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
error details. The read-only console should use this endpoint rather than
fetching individual `/orchestrator/runs/{run_id}` resources.

## Dashboard plan records

Authenticated `GET /dashboard/plans` returns a bounded page of plan metadata
and dependency structure. The `limit` parameter accepts 1 to 100 records
(default 50), and `offset` accepts 0 to 10,000 records (default 0). It includes
plan ID, goal, declared authorized
scope, approval state, creation timestamp, and step IDs/titles/actions/
dependencies. It deliberately omits every step's input payload. The read-only
console should use this endpoint instead of the full
`GET /orchestrator/plans` resource when rendering plan summaries.

## Orchestration session recovery

Authenticated `GET /orchestrator/sessions` returns a bounded page of persisted
prepared sessions for restoring the operator dashboard after a reload. The
`limit` parameter accepts 1 to 100 records (default 50), and `offset`
accepts 0 to 10,000 records (default 0). Each item contains its session and
plan IDs, creation time, step IDs/titles/actions, dependency links, and
readiness states. It does not expose step input payloads, task results, or
execution errors. The dashboard combines this endpoint with
`GET /dashboard/runs` to recover the latest session/run state and avoid
creating duplicate sessions after a page refresh.

## Dashboard task records

Authenticated `GET /dashboard/tasks` returns a bounded page of task metadata
for the read-only console. It supports `limit` from 1 to 100, `offset`
from 0 to 10,000, and an optional lifecycle `status` filter. The response
contains only task ID, title, assigned agent ID, status, and lifecycle
timestamps. It deliberately excludes task inputs, results, and error details;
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


## Operator web console

The React operator dashboard consumes authenticated endpoints for operational data and controlled task lifecycle actions, plus the public `/health`, `/ready`, and `/openapi.json` endpoints for liveness, dependency readiness, and version metadata. The header reports the API as ready only when `/health` and `/openapi.json` succeed and `/ready` returns success; a reachable but unready backend is distinguished from an unreachable API:

- `GET /dashboard/summary`, `/dashboard/tasks`, `/dashboard/plans`, `/dashboard/runs`, `/dashboard/reports`, `/dashboard/recent-activity`, and `/dashboard/agent-performance`.
- `GET /api/agents/` for agent metadata.
- `GET /ai/providers` and `/ai/usage`; plan and run lists use their payload-minimized dashboard endpoints.

The browser console supports creating pending tasks with a registered, non-disabled agent and an explicit authorization/scope confirmation. Queueing a pending task starts execution and therefore requires a separate browser confirmation; cancellation is available only before execution begins. Failed or cancelled non-orchestration tasks can be retried as a new pending task. Operators can enable or disable idle agents; running status remains execution-engine-managed, and disabling an agent does not interrupt work already running. The selected agent remains responsible for enforcing its server-configured target scope, and task-supplied scope overrides are rejected by the scoped security agents.

The Plans page supports plan authoring, non-executing validation, persistence, and explicit human approval with an audit note. Approval alone never starts work. For approved plans, the operator can prepare a session, create a run, materialize pending task records, and advance one dependency-ready step at a time with a separate confirmation for each advance. Materialization does not queue tasks. The Plans page restores saved session/run progress after reload using authenticated session history and bounded dashboard run data. Server-side approval checks, executor capability checks, and configured scope enforcement remain authoritative; browser confirmations are workflow safeguards, not security boundaries.

The Reports page reads completed Report Generation tasks through the authenticated `/dashboard/reports` endpoint. Report responses are bounded, limited to the report-generation agent, and redact common credential patterns; raw task inputs, raw results, metadata, and errors are never returned. The report body is rendered as escaped text, not HTML. Agent creation and AI provider configuration writes are not exposed in the console. The operator key is held in React memory only; disconnect clears the React Query cache and the key draft. The console provides an explicit refresh action and loads recent run progress through bounded dashboard requests.


## Cross-origin dashboard deployments

For a separately hosted dashboard, configure the backend environment variable
`NITO_CORS_ORIGINS` as a comma-separated allowlist of exact frontend origins,
for example `https://dashboard.example.com`. The backend rejects wildcard
origins, URL paths, credentials, and non-loopback plain HTTP origins. When the
allowlist is empty, cross-origin browser access remains disabled. The CORS
policy permits only GET requests and the `X-Nito-Approval-Key` request header;
it does not enable cross-origin state-changing API calls.
