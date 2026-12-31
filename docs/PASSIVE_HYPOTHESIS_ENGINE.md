# Passive Hypothesis Engine (Stage 4, priorities 1–4)

## Scope

This stage turns stored passive observations into cited hypotheses for four passive categories only:

1. Security misconfiguration: security headers and stored TLS facts.
2. CORS configuration: wildcard, null, reflected, and credentialed origins.
3. Exposed secrets and debug information in page text or response headers.
4. Dangling CNAME / subdomain takeover signals from stored DNS observations.

It does not submit forms, send payloads, or implement priorities 5+ (XSS, SQLi, CSRF, SSRF, authz testing). Every generated title starts with "Possible". Verified means a verified hypothesis, never "confirmed vulnerability".

## Passive capture

Crawler observations now include a bounded capture in `backend/app/services/passive_capture.py`:

- `response_headers`: allowlisted response headers (security, CORS, version headers). `Set-Cookie`, `Authorization`, and all non-allowlisted headers are dropped. Values are length-bounded and secret-like spans are replaced with `[REDACTED:<pattern_id>]`.
- `request_origin`: the recorded request Origin, when the fetcher has it.
- `tls`: protocol and certificate dates when the fetcher reports security details.
- `content_findings`: masked pattern matches from page text and response headers. Raw page text and raw secret values are never stored.
- `capture_version`: schema version for the capture fields.

`backend/tests/fixtures/passive/` holds the recorded HTML and header fixtures used by tests. No test uses a live network.

## Secret pattern source

Secret pattern formats are adapted from the default **gitleaks** ruleset (`https://github.com/gitleaks/gitleaks`, MIT license, `config/gitleaks.toml`):

- `aws-access-token`
- `github-pat`, `github-oauth`, `github-app-token`, `github-fine-grained-pat`
- `slack-access-token`
- `stripe-access-token`
- `gcp-api-key`
- `private-key`

Rule IDs keep the `gitleaks:` prefix, for example `secrets.gitleaks:github-pat`. Debug signatures cover common Python, Java, Node.js, PHP, SQL, and Werkzeug error markers.

## Rule catalogue

Rules live in `backend/app/services/passive_rules.py`. Every match requires at least one citation; no citation means no hypothesis.

| Rule prefix | Category | Examples |
| --- | --- | --- |
| `headers.*` | `configuration` | missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy; weak CSP or HSTS |
| `tls.*` | `configuration` | TLS 1.0/1.1, expired certificate (only when a TLS snapshot exists) |
| `cors.*` | `configuration` | wildcard origin, wildcard with credentials, null origin, reflected origin, credentialed specific origin |
| `secrets.*` | `information_disclosure` | gitleaks-derived secret patterns in content or headers (masked) |
| `debug:*` | `information_disclosure` | stack traces, SQL errors, debugger banners |
| `disclosure.version_header` | `information_disclosure` | `Server` or `X-Powered-By` values with version numbers |
| `dns.dangling_cname` | `configuration` | CNAME chain ending at a takeover-prone service suffix with no resolved address |

Limitations:

- CORS reflected-origin needs a recorded `request_origin`. If the fetcher did not record the request Origin header, the reflection rule is skipped.
- DNS takeover detection never sends an HTTP request to the CNAME target. It uses stored DNS data only, so it cannot confirm provider error pages.
- TLS rules run only when the fetcher supplied TLS details.

## Evidence citations and status model

Each citation becomes an Investigation Memory evidence item:

- `observation_id` linked to the cited observation.
- `provenance="observed"`, `stance="supports"`.
- `kind="http_response"` for page findings, `"configuration_snapshot"` for DNS findings.
- `content.source="passive_analysis"`, `rule_id`, `location`, masked `excerpt`, `target`, `page_url`.

Hypotheses are deduplicated by a deterministic fingerprint over rule id, target, location, and masked excerpt.

Status mapping:

- `discovered`: possible hypothesis with citations.
- `under_review`: verification started.
- `verified`: independent re-check passed and observed supporting evidence exists.
- `rejected`: independent re-check failed; contradicting observed evidence is recorded.
- `needs_evidence`: independent re-check could not confirm because cited data is missing or incomplete.

## Verification

`backend/app/services/passive_verifier.py` runs an independent stored-evidence re-check:

- Reads each cited observation by ID from Investigation Memory.
- Checks session ownership.
- Recomputes the condition with verifier-owned predicates (not the rule generator).
- Stores the result in `investigation_hypothesis_verifications` with method `independent_stored_evidence_recheck` and an evidence digest.
- Never contacts a target and never uses the phrase "confirmed vulnerability".

If cited evidence changes so the condition no longer holds, verification returns `failed` and the hypothesis moves to `rejected`.

## Investigation Memory schema additions

- `investigation_observations.kind` adds `dns_asset`; older databases are migrated by rebuilding the table and preserving rows.
- `investigation_hypotheses` adds `rule_id`, `origin`, and `fingerprint`, with a partial unique index on `(session_id, fingerprint)`.
- New table `investigation_hypothesis_verifications` stores verifier, verdict (`passed`/`failed`/`inconclusive`), method, checked observation IDs, digest, and summary.
- Existing lifecycle transitions are unchanged.

## DNS data path (priority 4)

`main` originally had A/AAAA and passive subdomains only, with no CNAME data. This stage adds:

- `backend/app/services/passive_dns.py`: `DnsResolver` protocol, bounded stdlib system resolver implementation for CNAME chains plus address status, and `collect_dns_records()`. Snapshots include `resolution.checked_at`.
- `asset_inventory` agent: optional `dns_records` collection when `NITO_PASSIVE_DNS_CNAME_ENABLED=true`; disabled by default and in CI. Output includes `dns_records` and a collection limit note.
- `backend/app/services/asset_memory_bridge.py` and `POST /investigations/sessions/{session_id}/imports/asset-inventory`: import a completed asset inventory task result as `dns_asset` observations. Out-of-scope hosts are skipped and counted.

Safer dangling-CNAME rule and verifier: flag only when the final CNAME target is a strict subdomain of a known takeover suffix (not the suffix apex), the stored resolution status is exactly `nxdomain` or `no_addresses`, the address list is empty, and `checked_at` (when present) is valid and not older than 168 hours. Timeouts, errors, stale snapshots, and `resolved` with an empty address list do not trigger the rule.

## TLS metadata and Origin tracking

- `backend/app/services/passive_tls.py` collects bounded TLS metadata for one in-scope host on port 443: protocol, cipher name, issuer, subject, and certificate validity times. It opens a TLS handshake only; it never sends HTTP data. Out-of-scope hosts, non-443 ports, and probe failures return `None`.
- The optional live Playwright fetcher captures an observed request `Origin` header when the browser sent one, and uses `collect_tls_metadata` as a fallback when the browser response has no TLS security details.
- The offline browser document endpoint accepts optional `request_origin` and `tls` fields and passes them through the same redaction and snapshot bounds (`build_tls_snapshot` now also keeps `cipher`).

## API

All endpoints use the existing approval-key dependency.

- `POST /investigations/sessions/{session_id}/passive-analysis` — run rules, create cited hypotheses, run verification.
- `POST /investigations/hypotheses/{hypothesis_id}/verify` — re-run verification for a passive hypothesis.
- `POST /investigations/sessions/{session_id}/imports/asset-inventory` — body `{"task_id": "..."}`; import DNS records from a completed asset inventory task.

## Legacy generic rules

The pre-existing generic `HypothesisEngine` rules in `research_engines.py` are active and now cite observations (issue #145). Each legacy rule is labelled with a `legacy.*` rule id and `origin="legacy-hypothesis-engine"`. When a hypothesis is created, each citation becomes a supporting evidence item with `provenance="observed"`, `stance="supports"`, `kind="http_response"`, a linked `observation_id`, and citation content (`source="legacy_hypothesis"`, rule id, location, excerpt, target, page URL). Hypotheses are deduplicated by title and deterministic fingerprint.

Legacy rules stay unverified (`discovered`): their conclusions need active or operator checks, so they do not enter the passive verifier automatically. The passive verify endpoint rejects hypotheses whose origin is not `passive-analysis`.

## Research Loop integration and restart recovery

`ResearchLoop` now runs the Stage 4 passive engine as part of the hypothesize step and verifies passive hypotheses during the verify step. A hypothesize step runs passive analysis first, then legacy generic rules, and returns all created hypothesis ids in one result. The loop skips generic debate for `passive-analysis` hypotheses because they already use the independent passive verifier.

Verify steps pick the first passive hypothesis in `discovered` or `under_review` state and run `PassiveAnalysisEngine.verify_hypothesis`. The verifier stores its record, evidence, and bounded status change. Hypotheses in `needs_evidence` are not retried in a loop, so the loop cannot spin; the operator must add evidence or review them. Loop progress is derived from persisted observations, hypotheses, evidence, and verification records. A new `ResearchLoop` instance after a process restart resumes from the same stage without extra checkpoint state.
