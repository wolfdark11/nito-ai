# Asset Inventory Agent v1

The first NITO inventory agent performs **passive DNS resolution only**.

## Trusted scope configuration

The allowlist is configured by the backend operator, not supplied by the task caller.

Set the environment variable `NITO_ASSET_INVENTORY_ALLOWED_DOMAINS` on the backend host to a comma-separated list of exact domains. Example for Windows PowerShell:

```powershell
$env:NITO_ASSET_INVENTORY_ALLOWED_DOMAINS = "example.com,example.org"
```

The setting applies to the current process environment. Configure it in the backend service's environment for persistent deployments. If it is missing, empty, malformed, or contains more than 100 domains, the agent fails closed and does not resolve the target.

Every task provides only:
- `target`: one fully-qualified domain name.

The normalized target must exactly match one entry in the server-configured allowlist. Domain names are normalized using IDNA, case folding, and an optional single trailing root dot. Wildcards, IP literals, malformed names, and out-of-scope targets are rejected before DNS resolution. Task-supplied `authorized_domains` is rejected and cannot expand the server allowlist.

The server-side allowlist is an operator-controlled authorization boundary. It does not independently prove legal ownership; the operator must verify permission before adding a domain.

## Behavior

- Resolves A/AAAA address results through the operating system resolver.
- Deduplicates and sorts returned addresses.
- Reports `scope_enforced: true` and `scope_source: "server_configuration"` for successful in-scope lookups.
- Does not perform port scans, service detection, HTTP requests, exploitation, or subdomain brute forcing.
- DNS results are observations, not proof of ownership.

## Task example

```json
{
  "title": "Inventory example.com",
  "agent_id": "nito-asset-inventory-001",
  "input": {
    "target": "example.com"
  }
}
```

The agent is registered during backend startup and uses the existing Execution Engine task lifecycle.
