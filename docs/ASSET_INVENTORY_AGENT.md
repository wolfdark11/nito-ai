# Asset Inventory Agent v1

The first NITO inventory agent performs **passive DNS resolution only**.

## Scope contract

Every task must provide:
- `target`: one fully-qualified domain name.
- `authorized_domains`: a non-empty list of exact domain names the operator is authorized to assess.

The normalized target must exactly match one entry in the authorization list. Wildcards, IP literals, suffix-based implicit matches, and out-of-scope targets are rejected before DNS resolution.

## Behavior

- Resolves A/AAAA address results through the operating system resolver.
- Deduplicates and sorts returned addresses.
- Does not perform port scans, service detection, HTTP requests, exploitation, or subdomain brute forcing.
- DNS results are observations, not proof of ownership or authorization. The operator remains responsible for confirming scope.

## Task example

```json
{
  "title": "Inventory example.com",
  "agent_id": "nito-asset-inventory-001",
  "input": {
    "target": "example.com",
    "authorized_domains": ["example.com"]
  }
}
```

The agent is registered during backend startup and uses the existing Execution Engine task lifecycle.
