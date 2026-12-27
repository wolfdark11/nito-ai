# Research Engines

This change implements Stages 4, 5, 6, 7, 8, and 10 of the research roadmap on top of Investigation Memory.

All engines are deterministic, rule-based, and offline. They do not contact targets, do not call cloud providers, and do not change hypothesis status. A hypothesis becomes `verified` only when an operator applies the existing evidence gate.

## Stage 4: Discovery Engine

`DiscoveryEngine.build_site_map(session_id)` builds a bounded map from stored observations:

- Pages: unique page URLs with titles and form counts.
- Explored paths: paths of observed pages.
- Unexplored paths: in-scope links seen on observed pages that have no page observation yet (at most 100).
- Form actions.
- Feature areas: `authentication`, `registration`, `support`, `upload`, `payment`, `admin`, `api`, `dashboard`, or `general`, classified by keywords.

No new database table is needed. The map is derived from Investigation Memory records, so progress persists with the observations themselves.

## Stage 5: Hypothesis Engine

`HypothesisEngine.generate(session_id, created_by=...)` turns observations into `discovered` hypotheses. Rules cover:

- File upload forms (`file_handling`).
- Password forms (`authentication`).
- POST forms with no visible anti-CSRF token field (`authorization`).
- Forms with client-controlled fields such as price, amount, role, or user_id (`business_logic`).
- Links to privileged areas (`authorization`) and common exposure paths such as `.env`, `.git`, backup, debug, swagger (`information_disclosure`).
- Links with query parameters (`input_validation`).

Each hypothesis records a rationale, required evidence, and a confidence from 15 to 25. Duplicate titles are skipped. At most 30 hypotheses are created per call. Every hypothesis starts as `discovered`.

## Stage 6: Multi-specialist critique

`HypothesisDebate.run(hypothesis_id, recorded_by=...)` runs rule-based reviewers:

- A category reviewer (`file_reviewer`, `authentication_reviewer`, and others) adds a context checklist.
- `evidence_skeptic` reports whether evidence is missing, non-observed, or observed.
- `contradiction_reviewer` adds a `contradicts` critique when contradicting evidence exists.
- `verification_reviewer` reminds that a verified hypothesis is a verified finding, not a confirmed exploit.

Critiques are stored as evidence with `kind: operator_note`, `provenance: inferred`, and `content.source: hypothesis_debate`. Repeated runs do not create duplicates. Disagreements are returned in the response.

This is a deterministic stand-in for a local LLM debate. The interface can later accept local Ollama reviewers without changing the storage shape.

## Stage 7: Evidence verification

`EvidenceVerification.summarize(hypothesis_id)` returns:

- Evidence counts by provenance (`observed`, `operator_supplied`, `inferred`) and stance.
- `can_verify`: true only when the current status allows `verified` and at least one observed supporting item exists.
- Separate lists for observations, inferences, and verified findings.
- Flags: `verified_without_observed_support` (critical), `contradicting_evidence_present` (warning, critical when verified), `no_evidence`, `unsupported_by_observed_evidence`, `operator_supplied_evidence_present`, `inferred_evidence_present`, `inconclusive`.

## Stage 8: Research Loop

`ResearchLoop` runs one action per explicit `step` call:

1. `observe` - blocked until at least one observation exists.
2. `hypothesize` - runs the Hypothesis Engine once.
3. `debate` - critiques the first hypothesis without critiques.
4. `verify` - returns `blocked` when a verified hypothesis lacks observed support or has contradicting evidence. It returns `action_taken` when an operator transition to verified is permitted, but it never performs that transition.
5. `observe_next` - proposes the next unexplored in-scope URL.
6. `decide` - completed summary of hypothesis status counts.

`plan` previews the next stage and pending actions. The loop is stateless; progress is the stored memory records. The loop never repeats pointless paid work, never marks a target as verified, and pauses for operator review on inconsistency.

## Stage 10: Kali bridge

`KaliMemoryBridge.import_completed_task(session_id, task_id, recorded_by=...)` links a completed Kali offline evidence import task:

- Requires a completed task from the Kali evidence import agent.
- Re-checks that the target is inside the current `NITO_SECURITY_ALLOWED_DOMAINS`.
- Creates one `discovered` hypothesis per finding, with a category mapped from the finding text.
- Attaches the finding as `imported_finding` evidence with `provenance: operator_supplied` and `stance: supports`.
- Skips duplicate titles.

Operator-supplied evidence can never satisfy the verified gate. Imported findings stay unverified until an operator records observed supporting evidence.

## API

All endpoints are mounted under `/investigations` and require `X-Nito-Approval-Key`.

| Method and path | Purpose |
| --- | --- |
| `GET /sessions/{session_id}/discovery` | Site and feature map |
| `POST /sessions/{session_id}/hypotheses/generate` | Generate hypotheses from observations |
| `POST /hypotheses/{hypothesis_id}/debate` | Record specialist critiques |
| `GET /hypotheses/{hypothesis_id}/verification` | Verification summary and flags |
| `GET /sessions/{session_id}/research-loop` | Loop plan preview |
| `POST /sessions/{session_id}/research-loop/step` | Run one loop step |
| `POST /sessions/{session_id}/imports/kali` | Link a completed Kali import task |

Error codes: 404 missing session, hypothesis, or task; 403 scope violation; 400 invalid request or task state.

## Limitations

- Rules are heuristics. A generated hypothesis is a lead for review, not a confirmed vulnerability.
- Classification uses keyword matching, not language understanding.
- The loop stops for operator review when it finds an inconsistent verified state; it has no background scheduler.
- The debate uses fixed reviewers; optional local LLM reviewers are a later improvement.
- The Kali bridge reads one completed task per call and stores no link back to the task beyond the stored evidence content.
