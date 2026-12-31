"""Stage 4 passive analysis engine: rules -> cited hypotheses -> verification."""

import hashlib
import sqlite3

from app.models.investigation import (
    EvidenceCreate,
    Hypothesis,
    HypothesisCreate,
    HypothesisDetail,
    Observation,
)
from app.models.passive_analysis import (
    PassiveAnalysisResult,
    PassiveCitation,
    PassiveHypothesisResult,
    PassiveVerificationResult,
)
from app.services.investigation_memory import (
    InvestigationMemory,
    investigation_memory,
)
from app.services.passive_rules import (
    PASSIVE_RULE_PREFIXES,
    Citation,
    RuleMatch,
    evaluate_observation,
)
from app.services.passive_verifier import (
    METHOD,
    VERIFIER_NAME,
    PassiveVerifier,
    passive_verifier,
)

MAX_PASSIVE_HYPOTHESES_PER_RUN = 60


def _all_observations(
    memory: InvestigationMemory, session_id: str
) -> list[Observation]:
    first = memory.list_observations(session_id, limit=100, offset=0)
    if first is None:
        raise LookupError("Investigation session not found")
    items = list(first)
    batch = first
    offset = 100
    while len(batch) == 100 and offset <= 10000:
        batch = memory.list_observations(session_id, limit=100, offset=offset) or []
        items.extend(batch)
        offset += 100
    return sorted(items, key=lambda item: (item.created_at, item.observation_id))


def _fingerprint(match: RuleMatch, citation: Citation) -> str:
    raw = "|".join(
        (
            match.rule_id,
            citation.target,
            citation.location,
            citation.excerpt,
        )
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


class PassiveAnalysisEngine:
    def __init__(
        self,
        memory: InvestigationMemory | None = None,
        verifier: PassiveVerifier | None = None,
    ) -> None:
        self._memory = memory or investigation_memory
        self._verifier = verifier or passive_verifier

    @staticmethod
    def _citation_model(citation: Citation) -> PassiveCitation:
        return PassiveCitation(
            observation_id=citation.observation_id,
            target=citation.target,
            location=citation.location,
            excerpt=citation.excerpt,
            page_url=citation.page_url,
        )

    @staticmethod
    def _evidence_kind_for(detail: HypothesisDetail) -> str:
        for item in detail.evidence:
            content = item.content if isinstance(item.content, dict) else {}
            if content.get("source") == "passive_analysis":
                return item.kind
        return "http_response"

    def _apply_verification(
        self, hypothesis_id: str, *, recorded_by: str
    ) -> tuple[PassiveVerificationResult, HypothesisDetail]:
        detail = self._memory.get_hypothesis(hypothesis_id)
        if detail is None:
            raise LookupError("Hypothesis not found")
        outcome = self._verifier.verify_detail(detail)
        record = self._memory.record_verification(
            hypothesis_id,
            verifier=VERIFIER_NAME,
            verdict=outcome.verdict,
            method=outcome.method,
            checked_observation_ids=list(outcome.checked_observation_ids),
            evidence_digest=outcome.evidence_digest,
            summary=outcome.summary,
        )
        kind = self._evidence_kind_for(detail)
        existing_verification_sources = {
            (
                str(item.content.get("source")),
                str(item.content.get("verdict")),
                str(item.content.get("evidence_digest")),
            )
            for item in detail.evidence
            if isinstance(item.content, dict)
        }
        status = detail.status
        if outcome.verdict == "passed":
            marker = ("passive_verification", "passed", outcome.evidence_digest)
            if marker not in existing_verification_sources:
                self._memory.add_evidence(
                    hypothesis_id,
                    EvidenceCreate(
                        kind=kind,
                        stance="supports",
                        provenance="observed",
                        summary=(
                            f"Independent re-check passed for {detail.rule_id}"
                        ),
                        content={
                            "source": "passive_verification",
                            "verdict": "passed",
                            "rule_id": detail.rule_id,
                            "method": outcome.method,
                            "evidence_digest": outcome.evidence_digest,
                            "checked_observation_ids": list(
                                outcome.checked_observation_ids
                            ),
                        },
                    ),
                    recorded_by=VERIFIER_NAME,
                )
            if status == "discovered":
                self._memory.update_status(
                    hypothesis_id, "under_review", updated_by=VERIFIER_NAME
                )
                status = "under_review"
            if status == "under_review":
                self._memory.update_status(
                    hypothesis_id, "verified", updated_by=VERIFIER_NAME
                )
                status = "verified"
        elif outcome.verdict == "failed":
            marker = ("passive_verification", "failed", outcome.evidence_digest)
            if marker not in existing_verification_sources:
                self._memory.add_evidence(
                    hypothesis_id,
                    EvidenceCreate(
                        kind=kind,
                        stance="contradicts",
                        provenance="observed",
                        summary=(
                            f"Independent re-check contradicted {detail.rule_id}"
                        ),
                        content={
                            "source": "passive_verification",
                            "verdict": "failed",
                            "rule_id": detail.rule_id,
                            "method": outcome.method,
                            "evidence_digest": outcome.evidence_digest,
                            "checked_observation_ids": list(
                                outcome.checked_observation_ids
                            ),
                        },
                    ),
                    recorded_by=VERIFIER_NAME,
                )
            if status in {"discovered", "under_review"}:
                self._memory.update_status(
                    hypothesis_id, "rejected", updated_by=VERIFIER_NAME
                )
                status = "rejected"
        else:
            if status == "verified":
                self._memory.update_status(
                    hypothesis_id, "under_review", updated_by=VERIFIER_NAME
                )
                status = "under_review"
            if status == "discovered":
                self._memory.update_status(
                    hypothesis_id, "under_review", updated_by=VERIFIER_NAME
                )
                status = "under_review"
            if status == "under_review":
                self._memory.update_status(
                    hypothesis_id, "needs_evidence", updated_by=VERIFIER_NAME
                )
                status = "needs_evidence"
        refreshed = self._memory.get_hypothesis(hypothesis_id)
        if refreshed is None:
            raise RuntimeError("Verified hypothesis could not be reloaded")
        return (
            PassiveVerificationResult(
                verification_id=record.verification_id,
                hypothesis_id=hypothesis_id,
                session_id=detail.session_id,
                rule_id=detail.rule_id,
                status=refreshed.status,
                verdict=outcome.verdict,
                summary=outcome.summary,
                method=outcome.method,
                checked_observation_ids=list(outcome.checked_observation_ids),
                evidence_digest=outcome.evidence_digest,
            ),
            refreshed,
        )

    def analyze(
        self,
        session_id: str,
        *,
        recorded_by: str,
        verify: bool = True,
    ) -> PassiveAnalysisResult:
        observations = _all_observations(self._memory, session_id)
        results: list[PassiveHypothesisResult] = []
        skipped_duplicates = 0
        verified_count = 0
        rejected_count = 0
        needs_evidence_count = 0
        seen_fingerprints: set[str] = set()

        for observation in observations:
            if len(results) >= MAX_PASSIVE_HYPOTHESES_PER_RUN:
                break
            for match in evaluate_observation(observation):
                if len(results) >= MAX_PASSIVE_HYPOTHESES_PER_RUN:
                    break
                if not match.citations:
                    continue
                primary = match.citations[0]
                fingerprint = _fingerprint(match, primary)
                if fingerprint in seen_fingerprints:
                    skipped_duplicates += 1
                    continue
                existing = self._memory.find_hypothesis_by_fingerprint(
                    session_id, fingerprint
                )
                if existing is not None:
                    seen_fingerprints.add(fingerprint)
                    skipped_duplicates += 1
                    continue
                try:
                    hypothesis = self._memory.create_hypothesis(
                        session_id,
                        HypothesisCreate(
                            category=match.category,
                            title=match.title,
                            description=match.description,
                            rationale=match.rationale,
                            required_evidence=match.required_evidence,
                            confidence=min(100, max(0, match.confidence)),
                        ),
                        created_by=recorded_by,
                        rule_id=match.rule_id,
                        origin="passive-analysis",
                        fingerprint=fingerprint,
                    )
                except sqlite3.IntegrityError:
                    seen_fingerprints.add(fingerprint)
                    skipped_duplicates += 1
                    continue
                seen_fingerprints.add(fingerprint)
                for citation in match.citations[:5]:
                    location = citation.location
                    target_label = citation.page_url or citation.target
                    self._memory.add_evidence(
                        hypothesis.hypothesis_id,
                        EvidenceCreate(
                            observation_id=citation.observation_id,
                            kind=match.evidence_kind,
                            stance="supports",
                            provenance="observed",
                            summary=(
                                f"Observed citation for {match.rule_id} at "
                                f"{target_label} ({location})"
                            )[:500],
                            content={
                                "source": "passive_analysis",
                                "rule_id": match.rule_id,
                                "location": citation.location,
                                "excerpt": citation.excerpt[:240],
                                "page_url": citation.page_url,
                                "target": citation.target,
                            },
                        ),
                        recorded_by=recorded_by,
                    )
                verdict: str | None = None
                final_hypothesis: Hypothesis = hypothesis
                if verify:
                    verification, final_hypothesis = self._apply_verification(
                        hypothesis.hypothesis_id, recorded_by=recorded_by
                    )
                    verdict = verification.verdict
                    if verdict == "passed":
                        verified_count += 1
                    elif verdict == "failed":
                        rejected_count += 1
                    else:
                        needs_evidence_count += 1
                results.append(
                    PassiveHypothesisResult(
                        hypothesis_id=final_hypothesis.hypothesis_id,
                        rule_id=match.rule_id,
                        category=match.category,
                        title=final_hypothesis.title,
                        status=final_hypothesis.status,
                        verdict=verdict,
                        citations=[
                            self._citation_model(item)
                            for item in match.citations[:5]
                        ],
                    )
                )
        return PassiveAnalysisResult(
            session_id=session_id,
            created=results,
            skipped_duplicates=skipped_duplicates,
            verified_count=verified_count,
            rejected_count=rejected_count,
            needs_evidence_count=needs_evidence_count,
        )

    def verify_hypothesis(
        self, hypothesis_id: str, *, recorded_by: str
    ) -> PassiveVerificationResult:
        detail = self._memory.get_hypothesis(hypothesis_id)
        if detail is None:
            raise LookupError("Hypothesis not found")
        if detail.origin != "passive-analysis" or not detail.rule_id.startswith(
            PASSIVE_RULE_PREFIXES
        ):
            raise ValueError("Hypothesis is not a passive-analysis hypothesis")
        result, _detail = self._apply_verification(
            hypothesis_id, recorded_by=recorded_by
        )
        return result


passive_analysis_engine = PassiveAnalysisEngine()
