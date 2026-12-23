# NITO AI Provider Gateway

## Purpose

The AI Provider Gateway gives NITO one provider-independent request contract. Agents and orchestration services must call this gateway rather than importing a vendor SDK or calling a provider directly.

## Supported adapters

- OpenAI Chat Completions API
- Anthropic Messages API
- Google Gemini generateContent API
- Ollama chat API
- One configurable OpenAI-compatible endpoint for compatible hosted providers

The adapters use Python's standard-library HTTP client. No vendor SDK or new runtime dependency is required.

## Configuration

Set provider credentials and current model identifiers only in the backend process environment or a secret manager. Never put credentials in the dashboard, source control, task payloads, or logs. Model identifiers are intentionally not hard-coded as defaults because provider model catalogs change.

| Variable | Purpose |
| --- | --- |
| `NITO_AI_OPENAI_BASE_URL` | OpenAI-compatible API base URL; defaults to `https://api.openai.com/v1` |
| `NITO_AI_OPENAI_API_KEY` | OpenAI credential |
| `NITO_AI_OPENAI_MODEL` | OpenAI model |
| `NITO_AI_ANTHROPIC_BASE_URL` | Anthropic API base URL; defaults to `https://api.anthropic.com/v1` |
| `NITO_AI_ANTHROPIC_API_KEY` | Anthropic credential |
| `NITO_AI_ANTHROPIC_MODEL` | Anthropic model |
| `NITO_AI_GEMINI_BASE_URL` | Gemini API base URL; defaults to Google's Generative Language API |
| `NITO_AI_GEMINI_API_KEY` | Gemini credential |
| `NITO_AI_GEMINI_MODEL` | Gemini model |
| `NITO_AI_OLLAMA_BASE_URL` | Ollama endpoint; HTTP is restricted to loopback hosts, while remote HTTPS endpoints are treated as cloud providers |
| `NITO_AI_OLLAMA_MODEL` | Optional Ollama model |
| `NITO_AI_COMPATIBLE_BASE_URL` | OpenAI-compatible provider base URL |
| `NITO_AI_COMPATIBLE_API_KEY` | Compatible provider credential |
| `NITO_AI_COMPATIBLE_MODEL` | Compatible provider model |
| `NITO_AI_DEFAULT_PROVIDER` | Default provider when no task route is set |
| `NITO_AI_ROUTE_PLANNING` | Planning route, for example `openai:your-model-id` |
| `NITO_AI_ROUTE_REPORTING` | Optional report-synthesis route, for example `ollama:your-local-model` |
| `NITO_AI_REPORTING_ENABLED` | Enables optional AI-assisted report synthesis; defaults to false |
| `NITO_AI_FALLBACKS` | Ordered fallback list, for example `anthropic:your-model-id,ollama:your-local-model` |
| `NITO_AI_CLOUD_ENABLED` | Server-side cloud permission; defaults to false |
| `NITO_AI_MAX_OUTPUT_TOKENS` | Global output-token ceiling; defaults to 4096 |
| `NITO_AI_MAX_ESTIMATED_COST_USD` | Optional process-local estimated cloud-spend ceiling in USD; cloud calls fail closed unless valid prices are configured for each selected route |
| `NITO_AI_TIMEOUT_SECONDS` | Per-request timeout from 1 to 180 seconds |
| `NITO_AI_PRICE_PROVIDER_MODEL_INPUT_PER_MILLION` | Optional input price for usage estimation |
| `NITO_AI_PRICE_PROVIDER_MODEL_OUTPUT_PER_MILLION` | Optional output price for usage estimation |

Task-specific route variables use the task type in uppercase, such as `NITO_AI_ROUTE_PLANNING` or `NITO_AI_ROUTE_REPORTING`. Provider/model pairs in fallback configuration are tried in order, with at most four distinct routes. Transient failures receive one bounded retry before fallback. Reporting synthesis is deliberately more conservative: it uses the first eligible provider, one attempt, and a maximum 20-second provider timeout so the deterministic report can fall back within the execution budget.

Cloud calls require both server-side `NITO_AI_CLOUD_ENABLED=true` and request-level `allow_cloud=true`. Before transport, cloud-bound message text is scrubbed for common API keys, access/refresh tokens, passwords, generic `secret` and client-secret fields, the NITO operator approval key, Bearer tokens, and PEM private-key blocks. Quoted JSON/YAML-style values, including values containing spaces or escaped quotes, are redacted as a whole. This is a best-effort safety filter, not a data-loss-prevention guarantee; operators must still avoid sending secrets or sensitive target data to cloud providers. Only Ollama endpoints on `localhost` or a loopback IP` are treated as local and exempt from cloud consent. A remote Ollama endpoint is treated as a cloud destination and requires both controls; its message text is redacted before transmission. Cloud use remains opt-in; a configured API key alone does not enable it.

## API

All routes require the configured operator approval credential.

- `GET /ai/providers`: provider names, type, model and enabled status. Secret values are never returned.
- `GET /ai/usage`: process-local token and optional estimated-cost aggregates.
- `POST /ai/plans/propose`: request a structured plan proposal. The response is not persisted, approved, or executed.

Example proposal request:

```json
{
  "goal": "Review HTTPS security headers",
  "authorized_scope": "example.test only",
  "allow_cloud": false
}
```

## Security and execution boundary

The gateway only generates model output. It does not execute tools, create tasks, approve plans, or access target systems. The planner forces `authorization_confirmed=false` regardless of what a model returns. A human must review, persist and approve a proposal through the existing plan workflow before execution can be considered.

The supplied scope and requested goal are restored from the authenticated request rather than trusted from model output. Report steps in model-generated plans are forced to `ai_assist: false` and `allow_cloud: false`; a model cannot grant consent for later report processing or cloud data sharing. An operator must explicitly edit those fields in a reviewed plan. Model-generated step inputs are still not proof of scope compliance. Human review and the existing execution-time capability checks remain mandatory. Do not send secrets or sensitive target data to cloud providers.

After reviewing the proposal, an operator can submit it to `POST /orchestrator/plans`, explicitly approve it through `POST /orchestrator/plans/{plan_id}/approve`, then use the existing session/run/materialize/advance endpoints. The proposal endpoint itself never starts that workflow.

## Accounting and limitations

Token usage is recorded in process memory. Estimated cost is available only when operator-supplied per-million-token rates are configured for the exact provider/model. Set `NITO_AI_MAX_ESTIMATED_COST_USD` to activate a hard ceiling for estimated cloud spend. Before a cloud request, the gateway reserves a conservative prompt-byte estimate plus the requested output-token ceiling multiplied by the bounded retry count; reservations are atomic across concurrent requests in the process. If pricing is missing or invalid for a cloud route, that route is skipped while the budget is active. The gateway rejects requests when the remaining budget cannot cover the estimate. Local loopback Ollama requests are not charged against the cloud budget. Usage and reservations are process-local, reset on restart, and are not a billing ledger; configure a lower ceiling than the actual provider account limit and monitor provider billing separately. NITO currently supports one backend process per SQLite database; multi-worker shared accounting is not implemented.

Provider errors are normalized and do not include response bodies or credential values. The gateway applies a global output-token ceiling, per-request timeout, bounded retries, and at most four configured provider routes.
