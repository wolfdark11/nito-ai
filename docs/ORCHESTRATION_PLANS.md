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

`POST /orchestrator/plans/{plan_id}/approve` requires both:
- Server configuration for `NITO_APPROVAL_KEY` and `NITO_APPROVAL_PRINCIPAL`.
- A request body explicitly setting `authorization_confirmed=true` and
  providing an approval note.

The API key is compared using a constant-time comparison. Missing server
configuration fails closed with HTTP 503; invalid credentials return HTTP 401.
The plan itself must also have `authorization_confirmed=true` before it can
be approved. Each approval is recorded once in a separate SQLite audit table;
database triggers prevent updates or deletion of approval records.

An approved plan reports `status=approved`, but it remains
`executable=false`. Approval does not create tasks, dispatch agents, or run
any operation. Execution requires a separate, future implementation.
