# Asset Inventory Agent

NITO Asset Inventory combines local DNS resolution with optional passive third-party datasets. It does not actively scan or probe target systems.

## Server-side authorization

The backend operator configures the shared exact-domain allowlist through `NITO_SECURITY_ALLOWED_DOMAINS`:

```env
NITO_SECURITY_ALLOWED_DOMAINS=example.com,example.org
```

Only exact fully-qualified domains in this server-side list are accepted. Wildcards, IP literals, malformed names, and task-supplied scope expansion are rejected. The operator must independently verify authorization before adding a domain.

## Passive data sources

- **System DNS resolver:** A/AAAA address resolution for the exact target.
- **Shodan / InternetDB:** Optional read-only observations from existing third-party indexes. These may include indexed hostnames, ports, services, technology indicators, and cloud-provider hints. They are not live-confirmed.
- **Certificate Transparency (crt.sh):** Optional certificate-log observations that can reveal names present in issued certificates. This is passive historical/public log data, not proof that a host is currently online or controlled by the target owner.

Enable certificate-transparency enrichment explicitly on the backend:

```env
NITO_CERTIFICATE_TRANSPARENCY_ENABLED=true
```

It is disabled by default. Queries are restricted to the exact server-allowlisted target and returned names are filtered to that domain and its subdomains. The client has a bounded timeout and response/record limits.

Shodan and InternetDB configuration is documented in `backend/.env.example`. InternetDB is opt-in and its terms should be reviewed before use.

## Interpreting results

The report preserves source attribution in `subdomain_sources` and includes an `evidence_notes` section. Treat:
- certificate names as certificate-log observations;
- IP, port, service, and technology details as third-party indexed observations that may be stale;
- cloud-provider matches as heuristic hints, not verified account ownership;
- DNS answers as resolver observations, not proof of legal ownership.

No active port scanning, service probing, HTTP fingerprinting, exploitation, or subdomain brute forcing is performed.
