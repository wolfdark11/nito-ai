# Backend Operations

## Health and readiness probes

- `GET /health` is a lightweight liveness response. It confirms the API
  process can answer requests but does not assert that dependencies are ready.
- `GET /ready` checks that SQLite can execute a trivial query and that the
  Execution Engine has started. It returns `503` while either dependency is
  unavailable and `200` with `{"status":"ready"}` when both are available.

Use `/health` for process liveness and `/ready` for traffic readiness. The
readiness response intentionally avoids returning internal database exception
details.


## Task list pagination

Authenticated `GET /tasks/` responses are bounded to 50 records by default.
The endpoint accepts `limit` from 1 to 100 and `offset` from 0 to 10,000.
An optional `status` filter is applied before pagination. Results use a stable
descending creation-time and task-ID order.
