# Asset Inventory Agent v1

The first NITO inventory agent performs **passive DNS resolution only** and is registered with the capability-aware Agent Orchestrator.

## Trusted scope configuration

The shared security allowlist is configured by the backend operator, not supplied by the task caller. Security agents use the same exact-domain policy.

Set the environment variable `NITO_SECURITY_ALLOWED_DOMAINS` on the backend host to a comma-separated list of exact domains. Example for Windows PowerShell:

```powershell
$env:NITO_SECURITY_ALLOWED_DOMAINS = "example.com,example.org"
```

The setting applies to the current process environment. Configure it in the backend service's environment for persistent deployments. If it is missing, empty, malformed, or contains more than 100 domains, the agent fails closed and does not resolve the target.

Every task provides only:
- `target`: one fully-qualified domain name.

The normalized target must exactly match one entry in the server-configured allowlist. Domain names are normalized using IDNA, case folding, and an optional single trailing root dot. Wildcards, IP literals, malformed names, and out-of-scope targets are rejected before DNS resolution. Task-supplied `authorized_domains` is rejected and cannot expand the server allowlist.

The server-side allowlist is an operator-controlled authorization boundary. It does not independently prove legal ownership; the operator must verify permission before adding a domain.

## Orchestrator integration

The agent is registered at backend startup with the capabilities `asset_inventory` and `passive_dns`. Dispatch it through `POST /orchestrator/dispatch` by requesting the `asset_inventory` capability:

```json
{
  "title": "Inventory example.com",
  "input": {
    "target": "example.com",
    "required_capabilities": ["asset_inventory"]
  }
}
```

The orchestrator selects the registered idle agent and the Execution Engine runs the passive DNS executor.

## Behavior

- Resolves A/AAAA address results through the operating system resolver.
- Deduplicates and sorts returned addresses.
- Reports `scope_enforced: true` and `scope_source: "server_configuration"` for successful in-scope lookups.
- Does not perform port scans, service detection, HTTP requests, exploitation, or subdomain brute forcing.
- DNS results are observations, not proof of ownership.
