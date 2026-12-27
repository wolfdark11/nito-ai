# Report Generation Agent

The built-in Report Generation agent always creates a deterministic Markdown
assessment. It can optionally add an AI-assisted draft synthesis through the
provider gateway. It never accesses target systems or performs network activity.

## Plan step input

A `report_generation` step supplies:

```json
{
  "target": "staging.example.test",
  "ai_assist": false,
  "allow_cloud": false,
  "findings": [
    {
      "title": "Example finding",
      "severity": "medium",
      "description": "A concise description.",
      "evidence": "A bounded evidence string.",
      "recommendation": "A practical remediation."
    }
  ]
}
```

The `findings` array may be empty when findings are expected from prerequisite
steps. Supported severity values are `critical`, `high`, `medium`, `low`,
and `info`. Finding text is bounded and escaped before being placed in
Markdown.

## Dependency aggregation

When the report step declares dependencies, the orchestration coordinator
attaches validated result context to the pending task. Callers cannot supply
the reserved `dependency_results` field through public task creation or plan
step input.

The agent:

- Converts structured `output.findings` items from direct dependencies into
  report findings.
- Converts `output.missing_security_headers` entries from the HTTPS headers
  agent into medium-severity findings.
- Includes each direct dependency's summary and structured output in a
  separate report section.
- Collapses identical findings from caller input and multiple dependencies
  using a case-insensitive, whitespace-normalized fingerprint. The report
  exposes the number of duplicate findings omitted.

If a dependency output includes a `target`, its normalized host must match the report target. Bare fully qualified domains and HTTPS origins are compared by host; case, IDNA form, and a trailing DNS dot are normalized. Malformed hostnames, IP literals, ports on bare-domain targets, non-standard HTTPS ports, URL credentials, paths, query strings (including empty ones), and fragments (including empty ones) are rejected. Mismatched-target data is rejected rather than mixed into the report.

Only direct dependencies are included. Add every required source step to the
report step's `depends_on` list. Upstream execution results are validated
against the shared `ExecutionResult` contract and only the `success`,
`summary`, and `output` fields are handed to downstream tasks.

## Limits and interpretation

- A plan contains at most 12 steps.
- Task input, including dependency context, remains bounded by the shared
  64 KiB JSON payload limit.
- At most 100 caller-supplied findings are accepted by the report input.
- The final executor result remains subject to the 256 KiB result limit.
- A generated report summarizes supplied and prerequisite-agent data; it is
  not an independent verification or compliance certification.


## Optional AI-assisted synthesis

AI synthesis is disabled unless the backend operator explicitly sets
`NITO_AI_REPORTING_ENABLED=true`. The plan step must also set
`ai_assist: true`. If the feature is disabled, no provider is configured, or
the provider returns an invalid response, the deterministic report is still
generated and its `ai_synthesis_status` records the outcome.

The prompt contains at most 30 findings and includes only each finding's
index, title, severity, description, and recommendation. Descriptions and
recommendations are truncated to 350 characters. The target field, evidence fields, raw dependency outputs, and raw cookie
headers are omitted. Finding titles, descriptions, and recommendations are
included after common credential patterns are redacted before every provider
call, including local providers. Operators should not place other sensitive
data in those finding text fields.

Cloud use requires both `allow_cloud: true` in the approved report step and
server-side `NITO_AI_CLOUD_ENABLED=true`. Otherwise the gateway will only
use an eligible local provider. Cloud requests also pass through the gateway's
credential redaction.

The reporting route uses one eligible provider attempt with a maximum
20-second timeout; provider failure falls back to the deterministic report.
The model must return a bounded JSON summary and a list of 1-based finding
indexes. If more than 30 findings exist, the report marks the synthesis as
partial and states that remaining findings were not included in model analysis. The response is validated; invalid or unavailable AI output is
discarded without failing the deterministic report. The generated synthesis
is clearly labeled as an AI draft and does not change deterministic finding
severities. An operator must verify it against the findings.
