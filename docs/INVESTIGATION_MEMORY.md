# Investigation Memory

## Purpose

Investigation Memory is the persistent record of what NITO has observed, what it suspects, and which evidence supports or contradicts each hypothesis. It is the foundation for the Discovery Engine, the Hypothesis Engine, multi-agent debate, and the Research Orchestrator.

This first slice stores operator-recorded entries. It does not collect data by itself and does not contact targets. A browser observation agent can later write to the same store through the same validation rules.

## Session anchor

Every memory record belongs to an existing orchestration session (`orchestration_sessions.session_id`). Sessions are created only for approved plans, so the session is the authorization anchor for all related observations, hypotheses, and evidence.

- Unknown session IDs return HTTP 404.
- Memory records are never shared between sessions.
- Evidence can link only to an observation from the same session.

## Data model

### Observations (`investigation_observations`)

A recorded fact about an authorized target, such as an observed page, feature, or form.

| Field | Meaning |
| --- | --- |
| `observation_id` | UUID primary key |
| `session_id` | Owning orchestration session |
| `kind` | `page`, `feature`, or `form` |
| `target` | Normalized domain; must be inside `NITO_SECURITY_ALLOWED_DOMAINS` |
| `summary` | Short description (3-500 characters) |
| `data` | Bounded JSON object (default `{}`) |
| `recorded_by` | Authenticated operator principal |
| `created_at` | UTC timestamp |

### Hypotheses (`investigation_hypotheses`)

A security hypothesis with an explicit rationale and lifecycle status.

| Field | Meaning |
| --- | --- |
| `hypothesis_id` | UUID primary key |
| `session_id` | Owning orchestration session |
| `category` | `authentication`, `authorization`, `input_validation`, `file_handling`, `business_logic`, `api_security`, `configuration`, or `information_disclosure` |
| `title` | Short title (3-200 characters) |
| `description` | Optional details (up to 2,000 characters) |
| `rationale` | Required reason for the hypothesis (5-2,000 characters) |
| `required_evidence` | Optional description of what would prove or disprove it (up to 1,000 characters) |
| `confidence` | Integer from 0 to 100 |
| `status` | Lifecycle status; new hypotheses always start as `discovered` |
| `created_by`, `updated_by` | Authenticated operator principals |
| `created_at`, `updated_at` | UTC timestamps |

### Evidence (`investigation_evidence`)

A provenance-tagged item attached to one hypothesis.

| Field | Meaning |
| --- | --- |
| `evidence_id` | UUID primary key |
| `session_id` | Same session as the parent hypothesis |
| `hypothesis_id` | Parent hypothesis |
| `observation_id` | Optional link to an observation in the same session |
| `kind` | `http_response`, `configuration_snapshot`, `source_review`, `imported_finding`, or `operator_note` |
| `stance` | `supports`, `contradicts`, or `context` |
| `provenance` | `observed`, `operator_supplied`, or `inferred` |
| `summary` | Short description (3-500 characters) |
| `content` | Bounded JSON object (default `{}`) |
| `recorded_by` | Authenticated operator principal |
| `created_at` | UTC timestamp |

Provenance keeps facts separate from claims:

- `observed`: recorded directly from an authorized observation or response.
- `operator_supplied`: reported by a person or imported export; not independently verified.
- `inferred`: derived by reasoning or a model; not a fact.

## Hypothesis lifecycle

| Current status | Allowed next statuses |
| --- | --- |
| `discovered` | `under_review`, `rejected` |
| `under_review` | `needs_evidence`, `verified`, `rejected`, `inconclusive` |
| `needs_evidence` | `under_review`, `rejected`, `inconclusive` |
| `verified` | `under_review` |
| `inconclusive` | `under_review` |
| `rejected` | none |

Rules:

- A new hypothesis always starts as `discovered`; creation cannot set another status.
- Every transition is explicit and records the authenticated operator in `updated_by`.
- Status changes follow the table above; skips such as `discovered` to `verified` return HTTP 409.
- `verified` requires at least one linked evidence item with `stance: supports` and `provenance: observed`. Operator-supplied, inferred, contradicting, and context-only evidence cannot satisfy this gate.
- Adding evidence never changes the status automatically; an operator must review the new evidence and make the transition.
- A `verified` hypothesis can return to `under_review`, for example after contradicting evidence appears.
- `verified` means the current evidence satisfies the recorded rationale. It is not proof of exploitability or business impact.

## API

All endpoints use the existing operator authentication dependency (`X-Nito-Approval-Key` header) and are registered under `/investigations`.

| Method and path | Purpose |
| --- | --- |
| `POST /investigations/sessions/{session_id}/observations` | Record a scoped observation |
| `GET /investigations/sessions/{session_id}/observations` | List observations newest first (bounded page) |
| `POST /investigations/sessions/{session_id}/hypotheses` | Create a hypothesis in `discovered` status |
| `GET /investigations/sessions/{session_id}/hypotheses` | List hypotheses newest first (bounded page) |
| `GET /investigations/hypotheses/{hypothesis_id}` | Get one hypothesis with its evidence |
| `POST /investigations/hypotheses/{hypothesis_id}/status` | Apply one allowed status transition |
| `POST /investigations/hypotheses/{hypothesis_id}/evidence` | Attach provenance-tagged evidence |

List endpoints accept `limit` from 1 to 100 (default 20) and `offset` from 0 to 10,000.

### Examples

Record an observation:

```json
{
  "kind": "form",
  "target": "app.example.test",
  "summary": "Support form accepts a receipt file and an order reference",
  "data": {
    "path": "/support",
    "method": "POST",
    "file_field": "receipt"
  }
}
```

Create a hypothesis:

```json
{
  "category": "authorization",
  "title": "Receipt download may accept another user's order reference",
  "description": "The receipt download endpoint uses a predictable order reference.",
  "rationale": "The support form response exposes a sequential order reference and the download link requires no additional ownership token.",
  "required_evidence": "Compare downloads for two accounts with swapped order references.",
  "confidence": 30
}
```

Attach observed supporting evidence:

```json
{
  "observation_id": "OBSERVATION_ID",
  "kind": "http_response",
  "stance": "supports",
  "provenance": "observed",
  "summary": "Account B downloaded Account A's receipt with a swapped order reference",
  "content": {
    "status_code": 200,
    "body_excerpt": "Receipt for order 1042"
  }
}
```

Change the status:

```json
{
  "status": "under_review"
}
```

## Validation, scope, and privacy

- Observation targets pass the same IDNA domain normalization as other NITO agents. URLs, IP literals, wildcards, and single-label hosts are rejected.
- Observation targets must exist in the server-side allowlist `NITO_SECURITY_ALLOWED_DOMAINS`. If the allowlist is missing or the target is not in it, the write fails closed with HTTP 403.
- `data` and `content` are validated as bounded, finite JSON (maximum 64 KiB, depth 12, 1,000 items, 8,192 characters per string) before persistence.
- Common credential values (API keys, access/refresh tokens, passwords, secrets, client secrets, the NITO approval key, bearer tokens, authorization values, and PEM private keys) are redacted in text fields and structured JSON before storage. This is a best-effort filter, not a data-loss-prevention guarantee.
- Responses never include raw credentials from the request.

## Security boundary and limitations

- The API records operator-supplied observations. It does not browse, scan, send requests, or verify that an observation is accurate.
- Scope enforcement is limited to the configured domain allowlist. A valid domain in the allowlist is not proof that the operator is authorized to test every path on it.
- The evidence gate checks evidence existence and provenance only. Human review remains responsible for judging whether the evidence actually proves the hypothesis.
- No browser automation, agent write access, dashboard view, or automatic status change exists yet. These are later roadmap stages.
- Investigation memory is stored in the same SQLite database and shares its single-process operational model.
