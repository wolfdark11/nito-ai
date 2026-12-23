# Orchestration Plans

NITO accepts bounded, structured plans with an explicit goal, authorized
scope, and at most 12 steps. Supported actions are asset inventory,
configuration audit, network audit, web application audit, HTTPS security-header
audit, and report generation. Unsupported actions and invalid dependency graphs are rejected.

## Validation and persistence

Authenticated operators can list recent persisted plans with
`GET /orchestrator/plans`. The endpoint accepts a bounded `limit` from 1 to
100 (default 50) and `offset` from 0 to 10,000, and includes each plan's
current approval state.

- `POST /orchestrator/plans/validate` validates a plan and returns its
  deterministic topological order. This stateless operation does not persist
  data or dispatch work.
- `POST /orchestrator/plans` stores it in SQLite as `pending_approval`.
- `GET /orchestrator/plans/{plan_id}` retrieves the plan.

## Operator authentication

The operator credential is configured with `NITO_APPROVAL_KEY` and
`NITO_APPROVAL_PRINCIPAL`. The key is compared using a constant-time
comparison. Protected endpoints require the `x-nito-approval-key` header.
The configured key must contain at least 32 ASCII bytes because HTTP header
values are ASCII-compatible; use a cryptographically random value rather than
a memorable password. The principal must be non-empty. The same operator
identity is used for approval audit records.

All agent management and agent inventory endpoints require authentication:

- `GET /api/agents/`
- `GET /api/agents/{agent_id}`
- `POST /api/agents/`
- `PATCH /api/agents/{agent_id}/capabilities`
- `PATCH /api/agents/{agent_id}/status`

All task creation, retrieval, listing, and queueing endpoints require
authentication:

- `POST /tasks/`
- `GET /tasks/`
- `GET /tasks/{task_id}`
- `POST /tasks/{task_id}/queue`

Persisted orchestration plan access and all state-changing orchestration
operations require authentication, including plan creation/retrieval,
approval, session preparation/retrieval, run creation, task materialization,
direct dispatch, and run advancement. The stateless plan-validation endpoint
is intentionally public because it does not persist or execute anything.
The root and health endpoints expose only service status.

## Authenticated approval and dispatch

Approval records are inserted once into an immutable SQLite audit table.
The following endpoints can queue or dispatch work and require the operator
credential:

- `POST /orchestrator/dispatch`
- `POST /orchestrator/runs/{run_id}/advance`
- `POST /tasks/{task_id}/queue`

Task creation only creates a pending record; it does not queue or execute
that task. Plan creation and validation also do not start execution.

## Sessions, runs, and task materialization

Only approved plans can create persisted sessions. Session preparation marks
dependency-free steps as `ready` and dependent steps as `blocked`.
Authenticated operators can create a scheduler run from a prepared session.
The scheduler atomically claims one ready step at a time, unlocks dependents
only after all prerequisites complete, and skips remaining work after failure.

`POST /orchestrator/runs/{run_id}/materialize` creates one pending Task per
plan step, preserving action, declared scope, capabilities, parameters, and
dependency metadata. The operation is atomic and rejects repeat
materialization. Tasks are not queued by this endpoint.

### Dependency result handoff

When a step becomes ready, the coordinator gathers the execution results of its **direct dependencies** from the same persisted run. Every dependency must have a completed task and a stored result. The coordinator attaches this context to the still-pending downstream task as `dependency_results` before dispatch. This field is reserved: public task creation and plan-step parameters cannot supply it. Only the validated `success`, `summary`, and `output` fields are handed off; executor metadata and artifact references are omitted. The update is transactional, bounded by the existing 64 KiB task input limit, and safe to retry when the same dependency context is already present. A missing, malformed, or oversized result fails the downstream step closed; it is never dispatched with incomplete dependency context.

The Report Generation agent consumes structured `findings` collections from dependency outputs and recognizes missing HTTPS security-header results. It also includes the structured outputs in its report. Only direct dependencies are passed automatically; include every required upstream step in the report step's `depends_on` list when its output is needed.

## Executor registration

The Execution Engine intentionally does not guess which executor belongs to
a newly created agent. Production agents must be registered with an
appropriate executor by the deployment's trusted application bootstrap.

For local integration testing only, NITO provides a simulated test executor.
It returns a successful test result and performs **no** inventory, scanning,
configuration review, or other security operation. It is disabled unless both
of these environment variables are explicitly configured:

- `NITO_ENVIRONMENT=development`
- `NITO_TEST_EXECUTOR_AGENT_IDS` with a comma-separated list of existing
  agent IDs that are permitted to use the simulated executor.

For example, after creating the local test agent
`nito-persistence-001`, set:

```powershell
$env:NITO_ENVIRONMENT = "development"
$env:NITO_TEST_EXECUTOR_AGENT_IDS = "nito-persistence-001"
```

Restart the backend after changing these variables. The test executor is
registered only for the listed IDs during application startup and is
unregistered during shutdown. Do not set these variables in production. A
simulated success must never be interpreted as a completed security audit.

## Controlled execution

Authenticated operators can list recent runs for a prepared session with
`GET /orchestrator/sessions/{session_id}/runs`. The endpoint accepts a bounded
`limit` from 1 to 100 (default 50) and `offset` from 0 to 10,000, and returns
an empty list when the session has no runs.

Authenticated operators can retrieve persisted run status and per-step progress
with `GET /orchestrator/runs/{run_id}`. After task materialization, each step
includes its linked task ID; before materialization that field is `null`.
Unknown run IDs return `404`.

The run advance endpoint dispatches at most one dependency-ready task at a
time through the existing Agent Orchestrator and Execution Engine. A later
call synchronizes the prior task result, advances the dependency graph, and
dispatches the next eligible step. A failed task fails the run and skips
remaining steps.

The supported plan action set remains limited to defensive inventory, audit,
and reporting categories. The declared authorized scope is passed to the
executor as context; the API does not independently verify asset ownership.
Only use this workflow against systems you own or are explicitly authorized
to assess. Approval and task dispatch do not bypass executor capability checks,
timeouts, retries, or execution history.


## Task cancellation

Authenticated operators can cancel tasks before execution begins with
`POST /tasks/{task_id}/cancel`. Pending and queued tasks can be cancelled.
Running tasks are not interrupted by this endpoint and return `409`; terminal
tasks also cannot be cancelled. A queued task that is cancelled remains in the
in-memory queue until a worker dequeues and skips it based on its persisted
terminal status.


## Retrying failed tasks

Authenticated operators can create a fresh pending copy of a failed or
cancelled task with `POST /tasks/{task_id}/retry`. The new task receives a new
ID and copies the original title, description, agent assignment, and input.
It is not queued or executed automatically; the operator must explicitly queue
it after reviewing the copied scope. Completed, pending, queued, and running
tasks cannot be retried through this endpoint. The original task and its
execution history remain unchanged.

Tasks materialized from an orchestration run are identified by the persisted run-to-task mapping and are not eligible for the generic retry endpoint. This check does not trust caller-controlled task input metadata. Create a new run from the prepared session so dependencies, result handoff, and step mappings are rebuilt consistently.


Orchestration step failure messages are sanitized and limited to 2,000
characters before persistence and when read back, matching task and execution
history error handling.


Plan task materialization acquires a SQLite write reservation before checking
existing mappings. Concurrent materialization requests therefore serialize:
one request creates the complete task set, and later requests receive the
already-materialized conflict without creating partial duplicate tasks.


Run-step completion and failure transitions are serialized with a SQLite write
reservation. If completion and failure are requested concurrently for the same
running step, exactly one terminal transition can succeed; the competing
request receives a normal invalid-state conflict.


Plan approval uses a serialized SQLite write transaction. If two authenticated
approval requests race for the same plan, exactly one immutable approval audit
record is created and the competing request receives an already-approved
conflict.


Materialized task dispatch is idempotent across backend processes. If another
worker has already moved the task to `queued` or `running`, repeated dispatch
requests return the current task state instead of failing the orchestration
run or enqueueing duplicate work. A task assigned by a competing process is
re-read before dispatch continues.

## Coordinator recovery and failure propagation

Run progress is persisted independently of the coordinator instance. If the
backend restarts after a step has been dispatched, the next advance request
re-reads the linked task before taking action:

- A queued or running task remains the active step and is not dispatched again.
- A completed task is recorded as a completed run step; only then can its
  dependents become ready.
- A failed or cancelled task fails the run, marks all remaining steps skipped,
  and cancels their pending or queued materialized tasks.
- A ready step whose task is still pending can be dispatched again through the
  idempotent materialized-task dispatch path.

This recovery behavior prevents a restarted coordinator from duplicating work
that is already queued or executing. It does not resume an executor coroutine
that was interrupted by a backend restart: the Execution Engine records that
task as failed during startup recovery, and the orchestration coordinator then
propagates that failure through the run. A new approved run is required after
an orchestration-managed task fails; the generic task retry endpoint is
intentionally unavailable for those tasks.

## Action-to-agent capability routing

Every materialized plan action adds a mandatory capability requirement before
the orchestrator selects an agent:

- `asset_inventory` requires `asset_inventory`.
- `configuration_audit` requires `configuration_audit`.
- `network_audit` requires `network_audit`.
- `web_application_audit` requires `web_application_audit`.
- `web_security_headers` requires `web_security_headers`.
- `report_generation` requires `report_generation`.

Any additional `required_capabilities` declared by the plan are combined with
the action-derived requirement. If no idle agent with a registered executor
supports every required capability, dispatch fails closed. It does not fall
back to an unrelated agent. The web security headers action is intentionally
separate from the broader web application audit action.

The built-in Configuration Audit agent evaluates a static configuration
snapshot supplied under the step's `input.settings` object. It does not
inspect the host or retrieve configuration itself. The Web Application Audit
agent performs one scoped HTTPS GET, does not read response bodies, and never
persists cookie values. The Report Generation agent can combine findings and
structured outputs from direct dependencies. `network_audit` remains a
schema-supported action without a built-in production executor; it fails
closed unless a compatible executor is explicitly registered.

## Execution Engine deployment constraint

The current Execution Engine uses an in-memory `asyncio.Queue` and
process-local locks. Startup recovery treats persisted running tasks as
interrupted. Run one backend application process/worker per SQLite database.
Multiple Uvicorn workers sharing the same database are not supported until a
durable shared queue and process-safe execution leases are implemented.


Execution-time capability enforcement applies the same action-to-capability
mapping used during agent selection. Before an executor starts, the Execution
Engine revalidates both the plan action and any additional explicit capability
requirements against the agent's current registry metadata. A capability change
between dispatch and execution therefore fails the task before invoking the
executor.
