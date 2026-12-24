# Asset Inventory and Shodan Recon

## Scope and safety model

Both agents require an exact target match in the server-side `NITO_SECURITY_ALLOWED_DOMAINS` allowlist. Task payloads cannot expand the allowlist. Third-party enrichment reads existing provider indexes only; it does not initiate port scans, probes, exploitation, or browser automation.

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
- Optional read-only enrichment from Shodan's main index or InternetDB.
- Collection of in-scope indexed hostnames/subdomains.
- Collection of indexed port observations and available service metadata.
- Technology indicators from indexed product, HTTP and CPE metadata.
- Cloud-provider hints from Shodan organization/ISP metadata when available. These are hints, not proof of cloud ownership.

The result includes the target, resolved addresses, subdomains, indexed service records, technology indicators, cloud-provider hints, provider status, collection limits, and scope metadata.

## NITO Shodan Recon

Agent ID: `nito-shodan-recon-001`

This dedicated agent performs the same read-only index enrichment workflow for one explicitly allowlisted domain. It does not initiate active scans or probes.

## Provider configuration

Set the exact authorized domain in `backend/.env`:

```env
NITO_SECURITY_ALLOWED_DOMAINS=example.com
NITO_SHODAN_API_KEY=
NITO_SHODAN_INTERNETDB_ENABLED=false
```

- When `NITO_SHODAN_API_KEY` is set, NITO uses the main Shodan API. Access to specific endpoints and query features depends on the account plan and credits.
- When the key is empty, InternetDB can be enabled with `NITO_SHODAN_INTERNETDB_ENABLED=true`. InternetDB requires no API key and is described by Shodan as free for non-commercial use. Check Shodan's current terms before enabling it, especially before using NITO commercially.
- When both providers are enabled, NITO prefers the main Shodan API and falls back to InternetDB if the main API request fails.
- Both integrations are disabled when no key is present and InternetDB is not explicitly enabled.
- Never commit real API keys or send them in chat. Restart the backend after changing environment values.

## InternetDB coverage and limits

InternetDB enriches up to 20 IP addresses already returned by DNS for the allowlisted target, with at most four concurrent requests. It can return:
- Open-port observations
- Hostnames
- CPE technology identifiers
- Tags
- Vulnerability identifiers

InternetDB records are IP-level observations. Shared hosting, reverse proxies, and CDNs can cause an IP to serve multiple unrelated domains, so a port or vulnerability record must not automatically be attributed to the named domain. The InternetDB vulnerability list may contain both verified and unverified entries; NITO labels that limitation and does not treat the list as confirmed findings.

## Reporting semantics and limits

- Provider observations are third-party indexed data, not proof that a service is currently reachable.
- Shodan main-index queries return at most 100 matches per target.
- HTTP HTML evidence from Shodan is bounded to 500 characters per record. Structured metadata is retained.
- InternetDB enrichment is limited to 20 DNS-resolved IPs per task.
- Cloud-provider labels are heuristic hints based on organization/ISP strings.
- Missing provider results do not prove that no subdomains, services, technologies, or cloud assets exist.
- Active port/service scanning, certificate-transparency collection, cloud-provider APIs, and deeper live technology validation are not implemented in this phase.
