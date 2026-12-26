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

## Validation

`POST /orchestrator/plans/validate` validates the plan and returns a
deterministic topological execution order. It does not create tasks, dispatch
agents, or execute any operation.

## Durable plan storage

`POST /orchestrator/plans` validates and stores a plan in SQLite. A stored
plan receives the `pending_approval` status and can be retrieved with
`GET /orchestrator/plans/{plan_id}`. Duplicate plan IDs are rejected.

Every stored plan remains marked as requiring human approval and
`executable=false`. The authorization scope is recorded as user-provided
metadata; it is not independently verified by this endpoint. There is no
approval or execution endpoint in this stage. A future approval workflow must
first add authenticated identity, authorization checks, immutable audit
records, and an explicit approval action before any task can be dispatched.
