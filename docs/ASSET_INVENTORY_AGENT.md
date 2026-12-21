# Asset Inventory Agent v1

The first NITO inventory agent performs **passive DNS resolution only**.

## Scope contract

Every task must provide:
- `target`: one fully-qualified domain name.
- `authorized_domains`: a non-empty list of at most 100 exact domain names the operator is authorized to assess.

The normalized target must exactly match one entry in the authorization list. Domain names are normalized using IDNA, case folding, and an optional single trailing root dot. Wildcards, IP literals, malformed names, and out-of-scope targets are rejected before DNS resolution.

The authorization list is an operator-supplied scope declaration, not independent proof of ownership or permission. Confirm authorization through the organization's normal approval process before submitting a task.

## Behavior

- Resolves A/AAAA address results through the operating system resolver.
- Deduplicates and sorts returned addresses.
- Does not perform port scans, service detection, HTTP requests, exploitation, or subdomain brute forcing.
- DNS results are observations, not proof of ownership or authorization.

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
