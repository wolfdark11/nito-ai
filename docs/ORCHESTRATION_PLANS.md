# Orchestration Plans

NITO accepts bounded, structured plans with an explicit goal, authorized
scope, and at most 12 steps. Supported actions are asset inventory,
configuration audit, network audit, web application audit, and report
generation. Unsupported actions and invalid dependency graphs are rejected.

## Validation and persistence

- `POST /orchestrator/plans/validate` validates a plan and returns its
  deterministic topological order.
- `POST /orchestrator/plans` stores it in SQLite as `pending_approval`.
- `GET /orchestrator/plans/{plan_id}` retrieves the plan.

## Authenticated approval and dispatch

The operator credential is configured with `NITO_APPROVAL_KEY` and
`NITO_APPROVAL_PRINCIPAL`. The key is compared using a constant-time
comparison. Approval records are inserted once into an immutable SQLite
audit table.

Every endpoint that can queue or dispatch work requires the same
`x-nito-approval-key` header:

- `POST /orchestrator/dispatch`
- `POST /orchestrator/runs/{run_id}/advance`
- `POST /tasks/{task_id}/queue`

The task creation endpoint only creates a pending record. It does not queue
or execute that task. Plan validation and plan creation also remain
non-executing operations.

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
