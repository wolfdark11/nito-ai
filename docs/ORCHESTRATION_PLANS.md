# Orchestration Plans

NITO accepts bounded, structured plans with an explicit goal, authorized
scope, and at most 12 steps. Supported actions are asset inventory,
configuration audit, network audit, web application audit, and report
generation. The schema rejects unsupported actions and invalid dependency
graphs.

## Validation and persistence

- `POST /orchestrator/plans/validate` validates a plan and returns a
  deterministic topological order.
- `POST /orchestrator/plans` stores it in SQLite as `pending_approval`.
- `GET /orchestrator/plans/{plan_id}` retrieves the plan.

## Authenticated approval

`POST /orchestrator/plans/{plan_id}/approve` requires `NITO_APPROVAL_KEY`
and `NITO_APPROVAL_PRINCIPAL` server configuration, plus an explicit
authorization confirmation and approval note. The key uses constant-time
comparison. Approval records are inserted once into an immutable SQLite
audit table.

## Sessions and dependency scheduling

Only approved plans can create persisted sessions. Session preparation marks
steps without dependencies as `ready` and dependent steps as `blocked`.
A session can create a scheduler run. The scheduler atomically claims one
ready step at a time, unlocks dependents only after all prerequisites
complete, and skips remaining work after a step fails.

## Task materialization

`POST /orchestrator/runs/{run_id}/materialize` requires an authenticated
operator and an approved plan. It creates one pending Task record per plan
step, preserving the action, declared scope, capabilities, parameters, and
dependency metadata. The operation is atomic and rejects repeat
materialization. It does not queue tasks, dispatch agents, or invoke
executors. Actual task dispatch remains a separate, explicitly gated stage.
