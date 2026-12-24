# NITO AI Operator Dashboard Guide

This guide describes the current authenticated dashboard workflow. It covers operator controls for registered agents and approved plans; it does not authorize assessment of systems you do not own or have explicit permission to assess.

## 1. Configure the local backend

From `backend`, copy the sample environment file:

```powershell
Copy-Item .env.example .env
```

Set `NITO_APPROVAL_KEY` to a randomly generated secret with at least 32 bytes of entropy. Keep it in the backend `.env` file only. Do not commit it, put it in frontend environment variables, or share it in screenshots or logs.

Set `NITO_SECURITY_ALLOWED_DOMAINS` to the exact domains the built-in network-capable agents may assess. Use only domains you own or are explicitly authorized to assess. Do not use wildcard entries. The browser's authorization checkbox is an operator attestation, not a security boundary; server-side agent scope checks are authoritative.

Keep cloud AI disabled unless you intentionally configure a provider, understand its data handling and costs, and explicitly enable both server-side cloud access and request-level consent. The local Ollama adapter does not require cloud access.

For local development, the Vite proxy forwards API paths to the backend, so CORS configuration is normally unnecessary. For a separately hosted frontend, set `NITO_CORS_ORIGINS` to exact HTTPS origins only. CORS is credential-free and permits only GET, POST, and PATCH with the operator-key and JSON content-type headers.

## 2. Start the services

Backend, from the `backend` directory:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Frontend, from the `frontend` directory:

```powershell
npm.cmd install
npm.cmd run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173/`. The frontend build can be checked with `npm.cmd run build`.

## 3. Dashboard pages

### Overview
Shows service readiness, task and agent counts, recent activity, and platform status. A green/healthy status indicates service availability, not that every agent or workflow is configured.

### Agents
Lists registered built-in agents and their capabilities. Operators can enable or disable agents that are not running. Running status remains execution-engine-managed.

Disabling an agent does not interrupt work already running. Queued tasks assigned to an agent that is disabled before dequeue fail closed rather than executing. Re-enable the agent before queueing new work for it.

### Tasks
Create a task by entering a title, selecting an enabled registered agent, and supplying a JSON object as task input. New tasks are created in `pending` state.

Queueing is a separate action with its own confirmation and starts execution. Cancellation is available only while a task is pending or queued. Failed or cancelled non-orchestration tasks can be retried as a new pending task. Tasks managed by an orchestration plan must be retried by creating a new plan run.

The scope checkbox records operator confirmation only. Network-capable agents independently enforce the server-configured domain allowlist and reject task-supplied scope overrides.

### Plans
The Plans page supports the following separate steps:

1. Author a structured plan in JSON.
2. Confirm the declared authorized scope and validate the plan.
3. Save it in pending-approval state.
4. Review the goal, scope, and steps; record human approval with an audit note.
5. Prepare a session.
6. Create a run.
7. Materialize pending task records.
8. Advance the run one step at a time, confirming each advance.

Approval does not execute work. Materialization creates pending tasks only; it does not queue them. Each run advance can dispatch at most one dependency-ready task. Built-in network-capable agents enforce `NITO_SECURITY_ALLOWED_DOMAINS`; unsupported actions fail closed if no compatible executor is registered.

The latest prepared session and run are restored from dashboard metadata after a page reload. The operator key itself remains in browser memory only.

### Execution Runs
Shows recent orchestration runs and their step states. A ready run can be materialized into pending task records. A materialized run can be advanced one step at a time, with an explicit confirmation.

### Security Reports
Shows completed reports produced by the built-in Report Generation agent. The API returns bounded report fields, redacts common credential patterns, and does not expose raw task inputs, raw results, metadata, or errors. Report content is displayed as escaped text, not HTML. Redaction is best-effort and is not a data-loss-prevention guarantee.

### AI Providers
Displays configured provider availability and process-local usage telemetry. Provider credentials are never returned by the dashboard. Provider configuration changes are not currently exposed in the UI.

## 4. Current limitations

- The dashboard does not register arbitrary executable agent code.
- AI provider settings are displayed but not edited from the dashboard.
- There is no run-cancellation control; task cancellation is available only before execution starts.
- The dashboard's browser smoke test and operator workflow still require manual validation on the target machine.
- The frontend repository currently does not include a committed lockfile; use `npm install` for local setup until a reviewed lockfile is added.

## 5. Operational safety

- Use only targets covered by the server-side allowlist and your explicit authorization.
- Never paste operator keys, API keys, cookies, or Authorization headers into support messages.
- Review a plan's scope and steps before recording approval.
- Materialize before advancing a run; do not assume approval or materialization executes work.
- Review completed reports and verify findings before treating them as confirmed vulnerabilities.
