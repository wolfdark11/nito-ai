# Configuration Audit Agent

The built-in Configuration Audit agent evaluates a caller-supplied snapshot. It
does not connect to a host, read local files, run commands, or change settings.
The operator is responsible for collecting the snapshot from an authorized
source and reviewing its accuracy.

## Plan step input

The step action is `configuration_audit`. Its `input` is materialized under
the task's `parameters` field. `target` must be a fully qualified domain name;
case, IDNA form, and a trailing DNS dot are normalized before it is returned:

```json
{
  "target": "staging.example.test",
  "settings": {
    "debug_mode": false,
    "default_credentials_enabled": false,
    "mfa_required": true,
    "audit_logging_enabled": true,
    "public_admin_interface": false,
    "encryption_at_rest": true,
    "password_min_length": 14,
    "session_timeout_minutes": 15,
    "tls_min_version": "1.3"
  }
}
```

Only scalar boolean, integer, and string values are accepted. The settings
object is limited to 100 entries and the overall task payload remains subject
to the shared JSON payload size and depth limits.

## Current baseline

| Setting | Expected value |
|---|---|
| `debug_mode` | `false` |
| `default_credentials_enabled` | `false` |
| `mfa_required` | `true` |
| `audit_logging_enabled` | `true` |
| `public_admin_interface` | `false` |
| `encryption_at_rest` | `true` |
| `password_min_length` | Integer greater than or equal to 12 |
| `session_timeout_minutes` | Integer from 1 to 30 |
| `tls_min_version` | TLS 1.2 or TLS 1.3 |

These are the agent's current static baseline checks, not a universal
compliance certification. Review the baseline against the system's actual
risk, policy, and regulatory requirements before relying on its findings.

## Result interpretation

The result includes:

- `findings`: settings that fail a baseline check or have the wrong scalar
  type, with severity, evidence, and a recommendation.
- `checked_settings`: known settings that were supplied and evaluated.
- `not_provided_settings`: known checks that could not be evaluated because
  the setting was omitted. Omitted settings are not treated as passing.
- `unassessed_settings`: supplied setting names for which this agent has no
  rule. Unknown settings are not treated as passing or failing.

The Report Generation agent can consume the structured `findings` output
when this step is a direct dependency of a `report_generation` step.
