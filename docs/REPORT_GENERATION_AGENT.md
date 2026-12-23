# Report Generation Agent

The built-in Report Generation agent creates a deterministic Markdown
assessment. It does not call an AI provider, access target systems, or perform
network activity.

## Plan step input

A `report_generation` step supplies:

```json
{
  "target": "staging.example.test",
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

If a dependency output includes a `target`, it must match the report target (case-insensitive, ignoring a trailing DNS dot). Mismatched-target data is rejected rather than mixed into the report.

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
