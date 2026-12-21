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


## Recent activity

Authenticated `GET /dashboard/recent-activity` returns a bounded list of
recent task and orchestration-run events. The `limit` parameter accepts 1 to
100 records (default 20), and `offset` accepts 0 to 10,000. Each item contains an event type, resource ID,
display label, current status, and creation timestamp. It does not expose task
inputs, results, or execution errors.


## Agent performance

Authenticated `GET /dashboard/agent-performance` returns aggregate execution
counts per registered agent, including completed, failed, and cancelled
attempts, completion ratio, and average duration when completed attempts are
available. The endpoint supports `limit` from 1 to 100 and `offset` from 0 to
10,000. It does not return task inputs, execution results, or error messages.
