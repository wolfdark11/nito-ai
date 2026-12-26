# Orchestration Plan Validation

NITO accepts a bounded, structured plan before any multi-step orchestration is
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

## Validation endpoint

`POST /orchestrator/plans/validate` validates the plan and returns a
deterministic topological execution order. It does not create tasks, dispatch
agents, or execute any operation. The response always marks the plan as
requiring human approval and not executable; a future execution workflow must
add a separate approval and authorization gate.
