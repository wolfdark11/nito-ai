"""Stage 10: link completed Kali offline import tasks into Investigation Memory.

Imported findings become hypotheses with operator-supplied evidence. They can
never satisfy the verified gate on their own.
"""

from app.agents.kali_evidence_import import AGENT_ID as KALI_AGENT_ID
from app.core.scope import configured_scope_domains, normalize_domain
from app.models.investigation import EvidenceCreate, Hypothesis, HypothesisCreate
from app.models.research import KaliBridgeResult
from app.services.investigation_memory import (
    InvestigationMemory,
    ScopeViolationError,
    investigation_memory,
)
from app.services.task_manager import task_manager


MAX_FINDINGS_PER_TASK = 100

CATEGORY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("authentication", ("login", "password", "session", "mfa", "auth", "credential")),
    ("authorization", ("access control", "authorization", "privilege", "idor", "role", "permission", "access")),
    ("file_handling", ("upload", "file", "path traversal", "directory traversal")),
    ("input_validation", ("injection", "xss", "sql", "command", "input validation", "cross-site")),
    ("api_security", ("api", "graphql", "token", "jwt", "cors")),
    ("information_disclosure", ("disclosure", "exposed", "leak", "leftover", "backup", ".git", ".env")),
    ("configuration", ("header", "tls", "ssl", "configuration", "misconfig", "default", "cookie", "flag")),
    ("business_logic", ("logic", "workflow", "price", "discount", "cart", "order")),
)


def map_finding_category(text: str) -> str:
    lowered = text.lower()
    for category, keywords in CATEGORY_KEYWORDS:
        if any(keyword in lowered for keyword in keywords):
            return category
    return "configuration"


class KaliMemoryBridge:
    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def _all_hypotheses(self, session_id: str) -> list[Hypothesis]:
        first = self._memory.list_hypotheses(session_id, limit=100, offset=0)
        if first is None:
            raise LookupError("Investigation session not found")
        items = list(first)
        batch = first
        offset = 100
        while len(batch) == 100 and offset <= 10000:
            batch = self._memory.list_hypotheses(session_id, limit=100, offset=offset) or []
            items.extend(batch)
            offset += 100
        return items

    def import_completed_task(
        self,
        session_id: str,
        task_id: str,
        *,
        recorded_by: str,
    ) -> KaliBridgeResult:
        existing = self._all_hypotheses(session_id)
        task = task_manager.get_task(task_id)
        if task is None:
            raise LookupError("Task not found")
        if task.agent_id != KALI_AGENT_ID:
            raise ValueError("Task is not a Kali offline evidence import")
        if task.status != "completed":
            raise ValueError("Kali evidence task is not completed")

        result = task.result if isinstance(task.result, dict) else None
        output = result.get("output") if result else None
        if not isinstance(output, dict):
            raise ValueError("Kali evidence task has no structured output")

        try:
            target = normalize_domain(str(output.get("target") or ""))
        except ValueError as exc:
            raise ValueError("Kali evidence task has an invalid target") from exc

        try:
            allowed = configured_scope_domains()
        except ValueError as exc:
            raise ScopeViolationError(
                "Authorized security scope is not configured; imported evidence was not linked"
            ) from exc
        if target not in allowed:
            raise ScopeViolationError(
                "Kali evidence target is outside the authorized security scope"
            )

        findings = output.get("findings")
        if not isinstance(findings, list):
            raise ValueError("Kali evidence task has no findings list")

        source_tool = str(output.get("source_tool") or "unknown")[:80]
        collected_at = str(output.get("collected_at") or "unknown")[:64]
        existing_titles = {item.title.strip().lower() for item in existing}

        created: list[Hypothesis] = []
        evidence_ids: list[str] = []
        skipped = 0
        for finding in findings[:MAX_FINDINGS_PER_TASK]:
            if not isinstance(finding, dict):
                skipped += 1
                continue
            title = str(finding.get("title") or "").strip()[:200]
            if len(title) < 3 or title.lower() in existing_titles:
                skipped += 1
                continue
            description = str(finding.get("description") or "").strip()[:2000]
            finding_evidence = str(finding.get("evidence") or "").strip()[:2000]
            recommendation = str(finding.get("recommendation") or "").strip()[:1000]
            severity = str(finding.get("severity") or "info").strip().lower()[:20]
            category = map_finding_category(f"{title} {description} {finding_evidence}")

            hypothesis = self._memory.create_hypothesis(
                session_id,
                HypothesisCreate(
                    category=category,
                    title=title,
                    description=description,
                    rationale=(
                        f"Imported from Kali offline export ({source_tool}, collected "
                        f"{collected_at}). Operator-supplied evidence is unverified."
                    ),
                    required_evidence=(
                        "Independent observed evidence from an authorized ZAP or "
                        "browser observation."
                    ),
                    confidence=10,
                ),
                created_by=recorded_by,
            )
            evidence = self._memory.add_evidence(
                hypothesis.hypothesis_id,
                EvidenceCreate(
                    kind="imported_finding",
                    stance="supports",
                    provenance="operator_supplied",
                    summary=f"Kali finding ({severity}): {title}"[:500],
                    content={
                        "source": "kali_offline_export",
                        "source_tool": source_tool,
                        "collected_at": collected_at,
                        "target": target,
                        "severity": severity,
                        "description": description,
                        "evidence": finding_evidence,
                        "recommendation": recommendation,
                    },
                ),
                recorded_by=recorded_by,
            )
            created.append(hypothesis)
            evidence_ids.append(evidence.evidence_id)
            existing_titles.add(title.lower())

        return KaliBridgeResult(
            session_id=session_id,
            task_id=task_id,
            target=target,
            created=created,
            evidence_ids=evidence_ids,
            skipped_duplicates=skipped,
        )


kali_memory_bridge = KaliMemoryBridge()
