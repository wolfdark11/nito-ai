# Orchestration Plans

NITO accepts a bounded, structured plan before multi-step orchestration is
implemented. Each plan must declare its goal and authorized scope and may
contain at most 12 steps.

## Supported step actions

- `asset_inventory`
- `configuration_audit`
- `network_audit`
- `web_application_audit`
- `report_generation`

Each step has a stable ID, optional agent assignment, required capabilities,
and dependency IDs. The schema rejects duplicate IDs, unknown dependencies,
self-dependencies, duplicate dependency edges, cycles, and unsupported actions.

## Validation and persistence

`POST /orchestrator/plans/validate` validates a plan and returns a
deterministic topological order. `POST /orchestrator/plans` validates and
stores it in SQLite with the `pending_approval` status. Retrieve it with
`GET /orchestrator/plans/{plan_id}`.

## Authenticated human approval

`POST /orchestrator/plans/{plan_id}/approve` requires server configuration
for `NITO_APPROVAL_KEY` and `NITO_APPROVAL_PRINCIPAL`, plus an explicit
authorization confirmation and approval note. The API key is compared using a
constant-time comparison. Missing configuration fails closed. Approval
records are written once to a separate SQLite audit table, and database
triggers prevent updates or deletion.

An approved plan is not executable. It may be used to prepare a persisted
orchestration session with `POST /orchestrator/plans/{plan_id}/sessions`.
Session preparation requires an authenticated operator and an approved plan.
The response identifies dependency-free steps as `ready` and dependent steps
as `blocked`; it does not create tasks, dispatch agents, or run operations.
Session state can be retrieved with `GET /orchestrator/sessions/{session_id}`.

## Dependency scheduler state machine

A prepared session can be converted into a persisted scheduler run by the
backend service. Only approved plans can produce sessions and runs. The
scheduler claims one ready step at a time, unlocks dependent steps only after
all dependencies complete, and marks remaining work as skipped if a step
fails. Run and step state is persisted in SQLite.

This is a state-machine foundation only. The scheduler does not create task
records, dispatch agents, or invoke executors; that integration is a separate
stage.

## Persisted dependency scheduler

A prepared session can create a persisted scheduler run through the backend
service. Only sessions backed by approved plans can create runs. The scheduler
atomically claims one ready step at a time, unlocks dependent steps only after
all prerequisites complete, and marks remaining ready/blocked steps as
skipped if a step fails. Run and step state is persisted in SQLite.

This is a state-machine foundation only. It does not create task records,
dispatch agents, or invoke executors.
