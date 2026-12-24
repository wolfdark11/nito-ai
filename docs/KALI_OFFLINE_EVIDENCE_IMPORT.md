# Kali Offline Evidence Import

## Purpose

NITO can accept a bounded JSON export prepared by an operator on a Kali workstation and turn it into normalized, reportable evidence. This is an offline import boundary, not a remote Kali controller.

The importer deliberately does **not**:
- open an SSH or other remote shell session;
- execute commands or launch Kali tools;
- initiate network connections or scan targets;
- read arbitrary uploaded files or filesystem paths;
- treat imported evidence as proof of ownership, authorization, or current exposure.

The operator runs any separately approved local audit process outside NITO, reviews its output, and submits a sanitized JSON evidence bundle to the authenticated `POST /integrations/kali/evidence` endpoint using the configured operator key. Only the supplied structured fields are processed. The endpoint creates a **pending** task; it does not queue or execute it. An operator must inspect the task and separately queue it through the normal dashboard/API workflow.

## Task input

To submit an offline export, send this JSON body to `POST /integrations/kali/evidence`:

```json
{
  "parameters": {
    "target": "local-kali-host",
    "source": "kali_offline_export",
    "source_tool": "local-audit-export",
    "collected_at": "2026-12-24T10:00:00Z",
    "findings": [
      {
        "title": "Audit logging is disabled",
        "severity": "high",
        "description": "The supplied configuration snapshot reports audit logging disabled.",
        "evidence": "audit_logging_enabled=false",
        "recommendation": "Enable and protect security-relevant audit logging."
      }
    ]
  }
}
```

## Validation and limits

- Only the exact source marker `kali_offline_export` is accepted.
- Unknown fields are rejected; command, shell, path, and live-scan options are not part of the schema.
- At most 100 findings are accepted.
- Titles are limited to 200 characters; descriptions and evidence to 2,000; recommendations to 1,000.
- Severity must be one of critical, high, medium, low, or info.
- Common password, secret, API-key, access-token, and bearer-token values are redacted before persistence.
- Imported findings are labeled `operator_supplied_unverified`; the importer does not independently verify them.

## Output and reporting

The endpoint returns the created pending task. After an operator separately queues and reviews its result, the execution output contains normalized findings, severity counts, source metadata, and explicit metadata confirming that no network activity, shell commands, or uploaded-file access occurred. The result can be passed as a trusted orchestration dependency to Report Generation.

Treat imported text as untrusted evidence. Review provenance and timestamps before making operational decisions. The import itself does not authorize follow-on tasks.
