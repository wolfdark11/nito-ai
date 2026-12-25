# Dashboard Research Views (Stage 9)

The dashboard has a new **Research** page backed by the research engine API from PR #135.

## What the operator can see

- **Investigation session:** paste an approved orchestration session ID and load its stored research memory.
- **Next loop stage:** the preview returned by `GET /investigations/sessions/{id}/research-loop` (stage, remaining actions, unexplored in-scope paths).
- **Site and feature map:** pages, titles, form counts, explored and unexplored paths, and feature areas from the Discovery Engine.
- **Hypotheses:** title, category, status, confidence, and a Review button for each hypothesis in the session.
- **Hypothesis review:** rationale, required evidence, recorded evidence with `kind`, `stance`, and `provenance`, plus the verification summary and flags. Observations, inferences, and verified findings stay separate.
- **Kali evidence bridge:** links a completed Kali import task as operator-supplied, unverified evidence.

## Operator actions

| Action | Endpoint |
| --- | --- |
| Generate hypotheses | `POST /investigations/sessions/{id}/hypotheses/generate` |
| Step research loop | `POST /investigations/sessions/{id}/research-loop/step` |
| Run specialist critique | `POST /investigations/hypotheses/{id}/debate` |
| Link Kali import task | `POST /investigations/sessions/{id}/imports/kali` |

Every action is explicit and operator-triggered. The page contains no auto-polling loop, no background stepping, and no button that marks a hypothesis as verified. Verification stays behind the existing Investigation Memory evidence gate.

## Safety and privacy

- The operator key remains in tab memory and is sent only as the `X-Nito-Approval-Key` header, using the same request helper as the rest of the dashboard.
- The page reads only from the local backend; it makes no direct requests to targets or providers.
- No new frontend dependencies were added. The component reuses the existing panel, table, pill, and notice styles.

## Files

- `frontend/src/Research.tsx`: the Research page component.
- `frontend/src/App.tsx`: exports the shared `get` and `request` helpers, adds the **Research** navigation entry, and renders the page.

## Validation

`npm run build` in `frontend` passes (`tsc --noEmit` and `vite build`). The page was not exercised in a live browser in this environment; it should be checked against a local backend with an approved session that has browser observations.
