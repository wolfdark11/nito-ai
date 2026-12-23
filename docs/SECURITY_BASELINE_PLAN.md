# NITO Security Baseline Plan

This example combines passive DNS inventory, a read-only web application response audit, a static configuration snapshot audit, and report generation in one approved orchestration plan.

## Preconditions

1. Configure the backend operator allowlist with exact domains in `NITO_SECURITY_ALLOWED_DOMAINS`.
2. Verify that the operator has permission to assess every listed domain.
3. Authenticate as an operator for plan creation, approval, and execution endpoints.

The plan's `authorized_scope` is an audit declaration. It does not expand or replace the server-side allowlist enforced independently by each agent.

## Example plan

```json
{
  "goal": "Collect scoped asset, HTTPS, and configuration evidence and generate a report",
  "authorized_scope": "example.com",
  "authorization_confirmed": false,
  "steps": [
    {
      "id": "asset-inventory",
      "title": "Collect passive DNS inventory",
      "action": "asset_inventory",
      "input": {
        "target": "example.com"
      }
    },
    {
      "id": "web-application-audit",
      "title": "Review web application response security",
      "action": "web_application_audit",
      "depends_on": ["asset-inventory"],
      "input": {
        "target": "example.com"
      }
    },
    {
      "id": "configuration",
      "title": "Review supplied application configuration",
      "action": "configuration_audit",
      "input": {
        "target": "example.com",
        "settings": {
          "debug_mode": false,
          "default_credentials_enabled": false,
          "mfa_required": true,
          "audit_logging_enabled": true,
          "public_admin_interface": false,
          "encryption_at_rest": true,
          "password_min_length": 14,
          "session_timeout_minutes": 15,
          "tls_min_version": "1.3"
        }
      }
    },
    {
      "id": "report",
      "title": "Generate combined security assessment",
      "action": "report_generation",
      "depends_on": ["asset-inventory", "web-application-audit", "configuration"],
      "input": {
        "target": "example.com",
        "findings": []
      }
    }
  ]
}
```

The plan validator returns a dependency order but does not execute anything. Human approval is mandatory. The authenticated operator must explicitly confirm authorization when approving the stored plan.

## Execution sequence

1. Validate the plan with `POST /orchestrator/plans/validate`.
2. Persist it with authenticated `POST /orchestrator/plans`.
3. Approve it with authenticated `POST /orchestrator/plans/{plan_id}/approve`, supplying `authorization_confirmed: true` and an approval note.
4. Prepare a session with `POST /orchestrator/plans/{plan_id}/sessions`.
5. Create a run with `POST /orchestrator/sessions/{session_id}/runs`.
6. Materialize pending tasks with `POST /orchestrator/runs/{run_id}/materialize`.
7. Advance the run with `POST /orchestrator/runs/{run_id}/advance`.

Plan materialization nests each step's input under `parameters`. Asset Inventory and Web Application Audit independently enforce the server-side domain allowlist before network access. Configuration Audit evaluates only the supplied settings snapshot. The final report step receives the structured outputs of all three direct dependencies.

## Safety limits

- Asset Inventory performs passive DNS resolution only.
- Web Application Audit sends a single read-only HTTPS GET, follows at most three in-scope HTTPS redirects, and does not read the response body or persist cookie values.
- Asset Inventory and Web Application Audit use exact server-configured domain matching.
- Configuration Audit performs no network or host inspection; omitted settings are reported as not provided, not as passing.
- Report Generation uses validated direct-dependency outputs and performs no network activity.
- The plan cannot bypass operator authentication, human approval, or the shared scope policy.
