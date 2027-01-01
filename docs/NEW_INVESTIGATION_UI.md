# New Investigation interface

The **New Investigation** dashboard page starts a scoped passive investigation
from ordinary form fields. Users do not write JSON.

## Workflow

1. **Target configuration** — enter a domain or HTTPS origin and confirm
   authorization. The form calls `POST /investigations/scope/preflight`, which
   is advisory only. The server allowlist (`NITO_SECURITY_ALLOWED_DOMAINS`) and
   the existing agent Policy Gate remain the final authority.
2. **Investigation type** — the list and capability labels come from
   `GET /investigations/capabilities`. Only `general_web_security` is runnable
   in this workflow. It composes the existing plan actions:
   - `asset_inventory` — passive DNS / index inventory
   - `web_application_audit` — one read-only HTTPS response review
   - `report_generation` — deterministic report from collected evidence only
     (depends on both steps; a failed dependency fails the report step closed)
3. **Options** — availability is reported by the backend. Passive analysis and
   evidence collection run in this workflow. Browser research and AI options
   are shown as unavailable or unused with the server reason.
4. **Plan and human approval** — the UI creates a normal `pending_approval`
   plan with `POST /orchestrator/plans`. The operator enters an approval note
   (minimum 10 characters) and explicitly confirms authorization before
   `POST /orchestrator/plans/{plan_id}/approve`.
5. **Execution** — after approval, the UI calls the existing session, run,
   materialize, and advance endpoints. It polls run progress. Execution
   failures show the sanitized step/task error.
6. **Evidence and findings** — after the audit step completes, the UI calls
   `POST /investigations/sessions/{session_id}/imports/web-application-audit`
   to import the sanitized response metadata as a page observation, then calls
   `POST /investigations/sessions/{session_id}/passive-analysis`.
7. **Results** — the report comes from the `report_generation` task result.
   Findings come from stored hypotheses and evidence in Investigation Memory.
   The event history is built from stored plan, approval, session, run, task,
   observation, and hypothesis records.

## Backend endpoints added

### `POST /investigations/scope/preflight`

Authenticated. Body: `{"target": "https://app.example.test"}`.

Returns `in_scope`, `normalized_domain`, `reason`, and
`policy_authority: "server_configuration"`.

- Normalizes the target (domain or HTTPS origin on port 443, no path/query).
- Checks the exact server-configured allowlist.
- Performs no network access and persists nothing.
- Never widens scope. The Policy Gate still decides at execution time.

### `GET /investigations/capabilities`

Authenticated. Returns dynamic backend state without secrets:

- scope configuration state and allowlist domain count
- DNS pinning, browser automation, and active-testing flags
- active testing module IDs/titles
- AI provider names/kinds/models/enabled flags and AI flags
- investigation type catalog with status
  (`passive_only`, `active_non_destructive`, `planned`), triggers, `runnable`,
  reason, and plan step templates
- workflow options with availability and reasons

The catalog is derived from `PlanAction`, registered agents/executors,
`list_modules()`, and current environment flags. It does not hardcode
frontend assumptions.

### `POST /investigations/sessions/{session_id}/imports/web-application-audit`

Authenticated. Body: `{"task_id": "..."}`.

Imports bounded, allowlisted, redacted response-header metadata from a
completed `nito-web-application-audit-001` task into Investigation Memory as
one `page` observation.

Checks performed:

- Task is a completed web application audit task.
- Session exists.
- Task `plan_id` matches the session's plan.
- Task `run_id` belongs to the same session.
- Task is the materialized task for that run step.
- Target domain is inside the configured scope.
- Headers pass `build_header_snapshot` (allowlist, bounded, redacted) and
  secret/debug scanning. Cookies, authorization values, and response bodies
  are never stored.

Errors: `404` unknown task/session, `400` wrong task/type/ownership or
incomplete task, `403` out-of-scope or unconfigured scope.

## Safety properties

- Capability labels are backend-driven; SQL injection is marked planned, and
  active XSS/CSRF are not implemented.
- This workflow never creates, approves, or runs active tests. The existing
  Active Testing workspace is unchanged.
- Plan approval is a separate explicit operator action. Approval alone does
  not execute work.
- AI output never becomes a verified finding. AI options are not used by this
  workflow.
- Missing evidence is not replaced with fabricated findings. The report step
  receives an empty `findings` list plus real dependency results only.
- Existing API contracts and the technical agent API are unchanged.

## Known limitations

- Only the General Web Security Assessment is runnable from the new page.
  Other categories are displayed with accurate status. Security Headers and
  Configuration Security remain available through the existing Plans and agent
  API.
- The web audit agent requires HTTPS on port 443 and a public IP. Local test
  targets such as `127.0.0.1` fail closed and show a genuine error.
- The page does not resume an investigation after a browser reload. Use the
  investigation ID (plan ID) in the Plans workspace to inspect saved state.
- Plan-run tasks are retried by starting a new investigation; completed steps
  are not duplicated. Pending or queued tasks can be cancelled with the
  existing task cancellation endpoint.
