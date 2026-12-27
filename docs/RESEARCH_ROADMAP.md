# NITO AI: Repository Audit and Unified Research Roadmap

## Snapshot

Audit date: 2026-12-24. Based on the live GitHub repository `wolfdark11/nito-ai`, the full clone and PR refs, the existing backend tests, and the dashboard build.

### Live repository state

- `main` contains only the initial backend commit; all later work is in a stack of open draft PRs.
- 132 open pull requests are stacked. Each targets the branch of the previous one. PR #129 targets an execution-engine branch, PR #131 targets PR #129's branch, and PR #132 targets PR #131's branch.
- Recorded CI state at audit time:
  - PR #129 (`eec5787b`): Backend Tests passed.
  - PR #131 (`2209d303`): Backend Tests and Frontend Build passed.
  - PR #132 (`b8422887`): Backend Tests passed; Frontend Build was not reported on that commit.
- PR #132 base was `86efd787`. PR #131 head had moved to `2209d303`, so PR #132 was behind its base branch. Its diff showed stale reversions of newer orchestration-session code, planner tests, and dashboard changes.
- No open issues were present. No secrets or credentials are stored in this workspace.

### Local verification performed

- Merged PR #131 into PR #132 locally without conflicts.
- Backend: 431 tests passed before new work.
- Frontend: `npm run build` (`tsc --noEmit && vite build`) succeeded.

## What is implemented

Verified from code and tests, not only from documentation:

- **Platform core:** FastAPI backend, SQLite persistence, agent registry, task manager, task and agent APIs, execution engine with recovery and cancellation handling.
- **Operational safety:** Server-side domain allowlist, operator approval key, scope-limited passive agents, error sanitization, bounded JSON payload validation, CORS configuration.
- **Security agents:** Asset Inventory (DNS), Shodan recon, InternetDB enrichment, Certificate Transparency, Configuration Audit, Web Security Headers, Web Application Audit, Report Generation, Kali Offline Evidence Import.
- **Orchestration:** Validated execution plans, persisted plans, immutable human approvals, sessions, runs, task materialization, stepwise advancement, orchestration resilience and budget controls.
- **AI Provider Gateway:** OpenAI, Anthropic, Gemini, Ollama, and OpenAI-compatible adapters; routing and fallbacks; retries; timeouts; token and estimated-cost accounting; cloud opt-in; secret redaction before cloud calls.
- **AI Planner:** Plan proposal generation, review/edit/approve workflow, forced human-authorization flag, response field restoration.
- **Dashboard:** React, TypeScript, Vite dashboard with plans, sessions, runs, approvals, tasks, reports, recovery after refresh, and operator controls.
- **Kali import:** Bounded offline export intake, redaction, pending-task creation, provenance warning in reports, and standard-library submitter client.

## What is missing or incomplete

- **Browser Research Engine:** no browser session management, page observation capture, form and element discovery, or session recovery.
- **Discovery Engine:** no site or feature map, capability classification, or explored/unexplored path tracking.
- **Hypothesis Engine:** no automatic hypothesis generation, prioritization, or deduplication.
- **Multi-agent debate:** no specialist critique loop, alternative explanations, or disagreement tracking.
- **Evidence verification at scale:** evidence gates exist for hypotheses only after this change; automatic evidence collection and verification policies are not implemented.
- **Research Orchestrator:** the loop Observe → Understand → Hypothesize → Analyze → Debate → Verify → Decide → Continue is not part of the execution core yet. Current orchestration schedules approved plan steps; it is not a research loop.
- **Investigation memory:** this change adds the first persistent foundation for observations, hypotheses, and evidence. Agent write access and dashboard views are not present yet.
- **Provider accounting across processes:** usage and spend reservations are process-local; documented as a known limitation.
- **Repository hygiene:** the PR stack is wide and draft-only. Integration requires owner review and approval; nothing should be merged to `main` without it.

## Unified roadmap

The order below keeps the existing architecture, the zero-dollar budget, and the local-first rule. Each stage is a small PR on top of the current stack, with offline tests and no live-target access in CI.

### Stage 1: Stabilize the stack (in progress)

- Sync PR #132 with the latest PR #131 head. Done locally on branch `fix/sync-kali-import-with-orchestration`; CI must rerun after the branch on GitHub is updated.
- Audit documentation and API security for the top PRs.
- With owner approval only, merge the stack from the bottom upward. Never merge directly to `main` and never merge without explicit owner approval.

### Stage 2: Provider Gateway (substantially complete)

- Existing gateway already covers adapters, route selection, fallbacks, retries, timeouts, usage limits, estimated-spend ceilings, cloud consent, and redaction.
- Optional follow-up: persistent usage ledger across restarts and multiple workers. Keep this deferred until a real paid-provider need exists.

### Stage 3a: Investigation Memory (this change)

- Persistent observations, hypotheses, and provenance-tagged evidence anchored to approved-plan sessions.
- Scope allowlist enforcement for observations, bounded JSON payloads, best-effort secret redaction, explicit status transitions, and a verified-evidence gate.
- Branch: `feature/investigation-memory-foundation`.

### Stage 3b: Browser Research Engine

- Add an optional Playwright-based browser session adapter behind the provider-independent style already used for AI.
- Enforce the domain allowlist before every navigation and subresource request.
- Capture observations into Investigation Memory: page URL and title, visible form descriptions, field labels and input types, links, and bounded response metadata. Do not store credentials or file contents.
- Support session start, stop, restart recovery, and timeouts.
- CI must use local recorded HTML fixtures only; no external network access.

### Stage 4: Discovery Engine

- Build a site and feature map from observations: pages, forms, capabilities, and transitions between areas.
- Classify feature areas (support, registration, dashboard, upload, payment).
- Track explored and unexplored paths per session so one rejected path does not stop the whole investigation.
- Store map state in Investigation Memory.

### Stage 5: Hypothesis Engine

- Generate hypotheses from observations and feature classifications.
- Record category, rationale, required evidence, and confidence.
- Prioritize hypotheses and detect duplicates.
- New hypotheses start as `discovered`; only evidence and operator review can verify them.
- Local Ollama models are the default backend; cloud use stays opt-in and budget-limited.

### Stage 6: Multi-agent debate

- Add specialist analyzers for authentication, authorization, inputs and APIs, files and uploads, business logic, and configuration and disclosure.
- Agents critique each other's conclusions and record alternative explanations as `context` or `contradicts` evidence.
- Track disagreements explicitly and request more evidence when confidence is low.
- Every conclusion passes the existing hypothesis lifecycle; agents cannot mark a hypothesis `verified`.

### Stage 7: Evidence verification

- Add verification policies per evidence kind and provenance.
- Preserve the current rule that `verified` needs at least one observed supporting item.
- Detect when contradicting evidence appears on a verified hypothesis and surface it for review.
- Reports must continue to separate observations, inferences, and verified findings.

### Stage 8: Research Orchestrator

- Implement the research loop in the execution core: Observe → Understand → Hypothesize → Analyze → Debate → Verify → Decide → Continue.
- Select the next permitted step, prevent pointless repetition, pause and resume, and recover from restart using Investigation Memory.
- Every automatic action passes through the Scope and Safety Controller; sensitive actions require human approval.

### Stage 9: Dashboard

- Add research views: observed pages and features, hypotheses with status and confidence, evidence with provenance, disagreements, remaining paths, and limitations.
- Keep all existing authentication and redaction rules.

### Stage 10: Kali integration

- Link imported Kali evidence into Investigation Memory as `operator_supplied` evidence.
- Keep it unverified until independent observed evidence supports it.
- Do not add offensive tool execution to NITO as part of this work.

## Working rules

- Work on independent branches; never commit to `main`.
- Open a PR for every change; re-check live PR and CI state before each push.
- Merge only with the owner's explicit approval.
- Add tests for new behavior and keep existing tests passing.
- Keep credentials out of source control, logs, task payloads, and chat.
- Practical testing must stay inside systems the owner controls or is explicitly authorized to assess.
- Do not describe a hypothesis as a confirmed vulnerability without sufficient evidence.
