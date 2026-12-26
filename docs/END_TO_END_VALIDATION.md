# Controlled End-to-End Validation

## Purpose

This test validates the integrated NITO AI core on a real local HTTP server
with controlled fixtures. It covers the path from plan approval to task
execution, deterministic reporting, browser observations, research engines,
the Investigation Memory evidence gate, Kali offline import, and dashboard
reads.

## How it runs

- File: `backend/tests/test_end_to_end_controlled_environment.py`.
- Runner: `python -m pytest tests/test_end_to_end_controlled_environment.py -v`
  (the full suite also runs it).
- The test starts the FastAPI application with its real lifespan on a random
  `127.0.0.1` port with `uvicorn`.
- The SQLite database is the isolated temporary database provided by
  `backend/tests/conftest.py`; no file in `backend/data` is used.
- The security scope is set to the fixture domain `app.example.test`.
- The operator key is a temporary test value set for the test only.

## Fixtures

All fixtures are local files under `backend/tests/fixtures/e2e/`:

- `configuration_snapshot.json`: configuration settings for the Configuration
  Audit agent.
- `kali_offline_export.json`: offline Kali export with one finding that
  contains a fake password to verify redaction.
- `support_portal.html` and `login.html`: page documents submitted to the
  browser observation endpoint.

No test step opens a real browser, contacts a target, or calls an external
provider. The cloud AI path stays disabled.

## Covered flow

1. Liveness and readiness probes (`GET /health`, `GET /ready`).
2. Operator authentication fails closed without a valid key.
3. Plan validation, creation, human approval, session and run creation, and
   task materialization.
4. Sequential dispatch and completion of the Configuration Audit and Report
   Generation tasks through the execution engine.
5. Report contents and task execution history.
6. Browser observation of scoped fixture pages and rejection of an
   out-of-scope URL.
7. Discovery map, deterministic hypothesis generation and deduplication,
   specialist debate, and research loop stepping without status changes.
8. Evidence gate: observed supporting evidence is required before a
   hypothesis can move to `verified`.
9. Kali offline import task execution, secret redaction, bridge into memory as
   `operator_supplied` evidence, and refusal to verify without observed
   support.
10. Dashboard summary, runs, plans, tasks, and recent activity reflect the
    completed state and never include task payloads or fake secrets.

## Limitations

- This is a backend integration test. It does not exercise the React dashboard
  in a browser and does not include the optional live Playwright session.
- Agents that require external network access (DNS inventory, Shodan, InternetDB,
  Certificate Transparency, live HTTPS checks) are covered by their existing
  mocked unit tests instead of this offline flow.
- The test uses the isolated temporary database and does not verify a
  production upgrade path.
