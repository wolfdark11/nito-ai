# Asset Inventory and Shodan Recon

## Scope and safety model

Both agents require an exact target match in the server-side `NITO_SECURITY_ALLOWED_DOMAINS` allowlist. Task payloads cannot expand the allowlist. Shodan integration performs read-only queries against Shodan's existing index; it does not initiate port scans, probes, exploitation, or browser automation.

## NITO Asset Inventory

Agent ID: `nito-asset-inventory-001`

Input:

```json
{
  "target": "example.com"
}
```

The agent performs:
- DNS A/AAAA resolution using the backend resolver.
- Optional Shodan-index enrichment when `NITO_SHODAN_API_KEY` is configured.
- Collection of in-scope indexed hostnames/subdomains.
- Collection of indexed port, transport, product, version, HTTP, and certificate metadata.
- Technology indicators from indexed product and HTTP metadata.
- Cloud-provider hints derived from organization/ISP metadata. These are hints, not proof of cloud ownership.

The result includes the target, resolved addresses, subdomains, indexed service records, technologies, cloud-provider hints, Shodan query status, collection limits, and scope metadata.

## NITO Shodan Recon

Agent ID: `nito-shodan-recon-001`

This is a dedicated agent for the same read-only Shodan query workflow. It accepts the same `target` input and returns indexed service observations, in-scope hostnames, technology indicators, and cloud-provider hints.

## Configuration

Set the following in `backend/.env`:

```env
NITO_SECURITY_ALLOWED_DOMAINS=example.com
NITO_SHODAN_API_KEY=
```

Put a valid Shodan API key in the local `.env` value only. Never commit it or send it in chat. Restart the backend after changing environment values. When the key is empty, DNS inventory continues and Shodan enrichment is explicitly reported as not configured.

## Reporting semantics and limits

- Shodan observations are third-party indexed observations, not proof that a service is currently reachable.
- The current implementation requests at most 100 matches per target.
- HTTP HTML evidence is bounded to 500 characters per record to keep task results within the platform's persisted-result size limit. Structured service metadata is retained.
- Cloud provider labels are heuristic hints based on organization/ISP strings.
- Missing Shodan results do not prove that no subdomains, services, technologies, or cloud assets exist.
- Active port/service scanning, certificate-transparency collection, cloud-provider APIs, and deeper technology validation are not implemented in this phase.
