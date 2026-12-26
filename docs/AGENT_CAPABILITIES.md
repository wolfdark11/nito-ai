# Agent Capabilities and Task Routing

## Purpose

Agent capabilities describe the kinds of work an agent is registered to handle. The Orchestrator uses this metadata to select an idle agent with a registered executor.

Capabilities are identifiers, not executable permissions. A capability label such as `web_audit` does not grant network access or authorize a scan. Executors must independently enforce target allowlists, authorization, and operational limits before performing security work.

## Register an agent

Use `POST /api/agents/`:

```json
{
  "id": "nito-web-auditor-001",
  "name": "NITO Web Auditor",
  "description": "Performs authorized web application security checks",
  "capabilities": [
    "web_audit",
    "http_analysis"
  ]
}
```

Capability values are trimmed and deduplicated case-insensitively. The first spelling is retained for display. Each agent may have at most 32 capability labels, and each label is limited to 64 characters. Invalid values return HTTP 422; duplicate agent IDs return HTTP 409.

## Update capabilities

Use `PATCH /api/agents/{agent_id}/capabilities`:

```json
{
  "capabilities": [
    "web_audit",
    "http_analysis",
    "header_review"
  ]
}
```

An empty list removes all capability labels. Unknown agent IDs return HTTP 404. Invalid or blank values return HTTP 422.

## Dispatch a task

Use `POST /orchestrator/dispatch`:

```json
{
  "title": "Review approved staging application",
  "description": "Check configured HTTP security headers",
  "input": {
    "target": "https://staging.example.test",
    "required_capabilities": [
      "web_audit",
      "header_review"
    ]
  }
}
```

The Orchestrator:
1. Validates that `required_capabilities` is a list of non-empty strings, with at most 32 entries and 64 characters per entry.
2. Selects an idle agent with a registered executor.
3. Requires the agent to contain every requested capability (case-insensitive match).
4. Rejects an explicitly requested agent if it is unavailable or lacks a required capability.
5. Creates and queues the task only after an eligible agent is selected.
6. Revalidates the agent capabilities immediately before execution; if capabilities changed or requirements are malformed, the task fails without invoking the executor.

If no eligible agent exists, dispatch returns HTTP 409. Invalid capability input is rejected before a task is created.

## Persistence and migration

Capabilities are stored as JSON in the `agents.capabilities` SQLite column. Existing databases receive the column additively with an empty-list default; existing agent records remain valid.

## Security boundary

Capability matching is rechecked at execution time, but remains a scheduling constraint only. It must never be treated as proof of authorization. Before executing a task, an executor must validate the approved target, scope, permitted actions, and applicable rate or resource limits. Task input is untrusted data and must not be interpreted as instructions to bypass those checks.


## Agent runtime status

The agent status endpoint accepts only `idle` and `disabled` as operator-managed states. The `running` state is owned by the Execution Engine and cannot be set or overwritten through the public status API. Attempts to change a currently running agent return HTTP 409. This prevents manual status changes from making an executing agent appear available for new work.


## Agent inventory pagination

Authenticated `GET /api/agents/` returns a bounded page of agents. The
endpoint accepts `limit` from 1 to 100 (default 50) and `offset` from 0 to
10,000. The response includes the total number of registered agents so
operator interfaces can display page counts. Internal orchestrator registry
reads remain unpaginated and are not affected by this API limit.


Agent metadata is bounded at the model/API boundary: IDs are limited to 128
characters, names to 120 characters, descriptions to 2,000 characters, and
capability lists to the existing 32-item maximum. Individual capability names
retain the existing 64-character validation.


## Built-in production agents

The backend bootstrap registers the following built-in agents and their executors:

- **Asset Inventory** (`asset_inventory`): passive DNS resolution for an exact server-configured domain allowlist. It does not scan ports or exploit services.
- **Configuration Audit** (`configuration_audit`): static review of a caller-supplied configuration snapshot. It performs no network access, host inspection, command execution, or configuration changes. The current baseline checks debug mode, default credentials, MFA, audit logging, public administrative exposure, encryption at rest, minimum password length, session timeout, and minimum TLS version. Its output distinguishes assessed, unknown, and omitted settings; omitted checks are not treated as passing.
- **Web Security Headers** (`web_security_headers`): focused read-only HTTPS response header review restricted to the server-configured exact-domain scope.
- **Web Application Audit** (`web_application_audit`): one scoped HTTPS GET that reviews security headers, HSTS and CSP policy signals, CORS wildcard exposure, cookie security attributes, and technology-disclosure headers. It does not read response bodies or persist cookie values.
- **Report Generation** (`report_generation`): deterministic Markdown report generation from supplied findings and validated outputs of direct prerequisite steps, with optional server-enabled AI draft synthesis through the provider gateway. It performs no target network activity.
- **Kali Offline Evidence Import** (`offline_security_evidence_import`): validates a bounded, operator-supplied JSON export from a Kali workstation, redacts common secret values, and normalizes findings for reporting. It executes no commands, accesses no uploaded files, and performs no network activity.

The plan schema also accepts `network_audit`, which does not currently have a built-in production executor. Dispatch fails closed unless a separately registered executor supports its required capability.
