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
