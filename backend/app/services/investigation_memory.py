import json
from datetime import datetime, timezone
from uuid import uuid4

from app.core.database import database
from app.core.scope import configured_scope_domains
from app.models.investigation import (
    EvidenceCreate,
    EvidenceRecord,
    Hypothesis,
    HypothesisCreate,
    HypothesisDetail,
    Observation,
    ObservationCreate,
    VerificationRecord,
)


ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    "discovered": frozenset({"under_review", "rejected"}),
    "under_review": frozenset(
        {"needs_evidence", "verified", "rejected", "inconclusive"}
    ),
    "needs_evidence": frozenset({"under_review", "rejected", "inconclusive"}),
    "verified": frozenset({"under_review"}),
    "rejected": frozenset(),
    "inconclusive": frozenset({"under_review"}),
}


class ScopeViolationError(ValueError):
    """Raised when an observation target is outside the authorized scope."""


class InvestigationMemory:
    """Persist scoped observations, hypotheses and provenance-tagged evidence."""

    @staticmethod
    def _require_session(conn, session_id: str) -> None:
        row = conn.execute(
            "SELECT session_id FROM orchestration_sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            raise LookupError("Investigation session not found")

    @staticmethod
    def _validate_page(limit: int, offset: int) -> None:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Investigation list limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError(
                "Investigation list offset must be between 0 and 10000"
            )

    @staticmethod
    def _row_to_observation(row) -> Observation:
        return Observation(
            observation_id=row["observation_id"],
            session_id=row["session_id"],
            kind=row["kind"],
            target=row["target"],
            summary=row["summary"],
            data=json.loads(row["data_json"]),
            recorded_by=row["recorded_by"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    @staticmethod
    def _row_to_hypothesis(row) -> Hypothesis:
        return Hypothesis(
            hypothesis_id=row["hypothesis_id"],
            session_id=row["session_id"],
            category=row["category"],
            title=row["title"],
            description=row["description"],
            rationale=row["rationale"],
            required_evidence=row["required_evidence"],
            confidence=row["confidence"],
            status=row["status"],
            rule_id=row["rule_id"] if "rule_id" in row.keys() else "",
            origin=row["origin"] if "origin" in row.keys() else "operator",
            fingerprint=(
                row["fingerprint"] if "fingerprint" in row.keys() else None
            ),
            created_by=row["created_by"],
            updated_by=row["updated_by"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    @staticmethod
    def _row_to_evidence(row) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=row["evidence_id"],
            session_id=row["session_id"],
            hypothesis_id=row["hypothesis_id"],
            observation_id=row["observation_id"],
            kind=row["kind"],
            stance=row["stance"],
            provenance=row["provenance"],
            summary=row["summary"],
            content=json.loads(row["content_json"]),
            recorded_by=row["recorded_by"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    @staticmethod
    def _row_to_verification(row) -> VerificationRecord:
        return VerificationRecord(
            verification_id=row["verification_id"],
            session_id=row["session_id"],
            hypothesis_id=row["hypothesis_id"],
            verifier=row["verifier"],
            verdict=row["verdict"],
            method=row["method"],
            checked_observation_ids=json.loads(
                row["checked_observation_ids_json"] or "[]"
            ),
            evidence_digest=row["evidence_digest"],
            summary=row["summary"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def add_observation(
        self,
        session_id: str,
        data: ObservationCreate,
        *,
        recorded_by: str,
    ) -> Observation:
        try:
            allowed_targets = configured_scope_domains()
        except ValueError as exc:
            raise ScopeViolationError(
                "Authorized security scope is not configured; observation was not recorded"
            ) from exc
        if data.target not in allowed_targets:
            raise ScopeViolationError(
                "Observation target is outside the authorized security scope"
            )

        observation_id = str(uuid4())
        created_at = datetime.now(timezone.utc)
        with database.connect() as conn:
            self._require_session(conn, session_id)
            conn.execute(
                """
                INSERT INTO investigation_observations (
                    observation_id, session_id, kind, target, summary,
                    data_json, recorded_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation_id,
                    session_id,
                    data.kind,
                    data.target,
                    data.summary,
                    json.dumps(
                        data.data,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                    recorded_by,
                    created_at.isoformat(),
                ),
            )
        return Observation(
            observation_id=observation_id,
            session_id=session_id,
            kind=data.kind,
            target=data.target,
            summary=data.summary,
            data=data.data,
            recorded_by=recorded_by,
            created_at=created_at,
        )

    def get_observation(self, observation_id: str) -> Observation | None:
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT observation_id, session_id, kind, target, summary,
                       data_json, recorded_by, created_at
                FROM investigation_observations
                WHERE observation_id = ?
                """,
                (observation_id,),
            ).fetchone()
        return self._row_to_observation(row) if row is not None else None

    def list_observations(
        self,
        session_id: str,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> list[Observation] | None:
        """Return newest-first observations, or None for an unknown session."""
        self._validate_page(limit, offset)
        with database.connect() as conn:
            session = conn.execute(
                "SELECT session_id FROM orchestration_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if session is None:
                return None
            rows = conn.execute(
                """
                SELECT observation_id, session_id, kind, target, summary,
                       data_json, recorded_by, created_at
                FROM investigation_observations
                WHERE session_id = ?
                ORDER BY created_at DESC, observation_id DESC
                LIMIT ? OFFSET ?
                """,
                (session_id, limit, offset),
            ).fetchall()
        return [self._row_to_observation(row) for row in rows]

    def create_hypothesis(
        self,
        session_id: str,
        data: HypothesisCreate,
        *,
        created_by: str,
        rule_id: str = "",
        origin: str = "operator",
        fingerprint: str | None = None,
    ) -> Hypothesis:
        hypothesis_id = str(uuid4())
        now = datetime.now(timezone.utc)
        with database.connect() as conn:
            self._require_session(conn, session_id)
            conn.execute(
                """
                INSERT INTO investigation_hypotheses (
                    hypothesis_id, session_id, category, title, description,
                    rationale, required_evidence, confidence, status,
                    rule_id, origin, fingerprint,
                    created_by, updated_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'discovered', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    session_id,
                    data.category,
                    data.title,
                    data.description,
                    data.rationale,
                    data.required_evidence,
                    data.confidence,
                    rule_id,
                    origin,
                    fingerprint,
                    created_by,
                    created_by,
                    now.isoformat(),
                    now.isoformat(),
                ),
            )
        return Hypothesis(
            hypothesis_id=hypothesis_id,
            session_id=session_id,
            category=data.category,
            title=data.title,
            description=data.description,
            rationale=data.rationale,
            required_evidence=data.required_evidence,
            confidence=data.confidence,
            status="discovered",
            rule_id=rule_id,
            origin=origin,
            fingerprint=fingerprint,
            created_by=created_by,
            updated_by=created_by,
            created_at=now,
            updated_at=now,
        )

    def find_hypothesis_by_fingerprint(
        self, session_id: str, fingerprint: str
    ) -> Hypothesis | None:
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT hypothesis_id, session_id, category, title, description,
                       rationale, required_evidence, confidence, status,
                       rule_id, origin, fingerprint,
                       created_by, updated_by, created_at, updated_at
                FROM investigation_hypotheses
                WHERE session_id = ? AND fingerprint = ?
                """,
                (session_id, fingerprint),
            ).fetchone()
        return self._row_to_hypothesis(row) if row is not None else None

    def list_hypotheses(
        self,
        session_id: str,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> list[Hypothesis] | None:
        """Return newest-first hypotheses, or None for an unknown session."""
        self._validate_page(limit, offset)
        with database.connect() as conn:
            session = conn.execute(
                "SELECT session_id FROM orchestration_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if session is None:
                return None
            rows = conn.execute(
                """
                SELECT hypothesis_id, session_id, category, title, description,
                       rationale, required_evidence, confidence, status,
                       rule_id, origin, fingerprint,
                       created_by, updated_by, created_at, updated_at
                FROM investigation_hypotheses
                WHERE session_id = ?
                ORDER BY created_at DESC, hypothesis_id DESC
                LIMIT ? OFFSET ?
                """,
                (session_id, limit, offset),
            ).fetchall()
        return [self._row_to_hypothesis(row) for row in rows]

    def get_hypothesis(self, hypothesis_id: str) -> HypothesisDetail | None:
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT hypothesis_id, session_id, category, title, description,
                       rationale, required_evidence, confidence, status,
                       rule_id, origin, fingerprint,
                       created_by, updated_by, created_at, updated_at
                FROM investigation_hypotheses
                WHERE hypothesis_id = ?
                """,
                (hypothesis_id,),
            ).fetchone()
            if row is None:
                return None
            evidence_rows = conn.execute(
                """
                SELECT evidence_id, session_id, hypothesis_id, observation_id,
                       kind, stance, provenance, summary, content_json,
                       recorded_by, created_at
                FROM investigation_evidence
                WHERE hypothesis_id = ?
                ORDER BY created_at ASC, evidence_id ASC
                """,
                (hypothesis_id,),
            ).fetchall()
            verification_rows = conn.execute(
                """
                SELECT verification_id, session_id, hypothesis_id, verifier,
                       verdict, method, checked_observation_ids_json,
                       evidence_digest, summary, created_at
                FROM investigation_hypothesis_verifications
                WHERE hypothesis_id = ?
                ORDER BY created_at ASC, verification_id ASC
                """,
                (hypothesis_id,),
            ).fetchall()
        hypothesis = self._row_to_hypothesis(row)
        return HypothesisDetail(
            **hypothesis.model_dump(),
            evidence=[
                self._row_to_evidence(evidence_row)
                for evidence_row in evidence_rows
            ],
            verifications=[
                self._row_to_verification(item)
                for item in verification_rows
            ],
        )

    def update_status(
        self,
        hypothesis_id: str,
        status: str,
        *,
        updated_by: str,
    ) -> HypothesisDetail:
        """Apply one explicit operator status transition.

        A hypothesis cannot become verified without at least one supporting
        evidence item that has observed provenance.
        """
        updated_at = datetime.now(timezone.utc)
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status FROM investigation_hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if row is None:
                raise LookupError("Hypothesis not found")
            current = row["status"]
            allowed = ALLOWED_STATUS_TRANSITIONS.get(current, frozenset())
            if status not in allowed:
                raise ValueError(
                    f"Cannot move hypothesis from '{current}' to '{status}'"
                )
            if status == "verified":
                supporting = conn.execute(
                    """
                    SELECT 1
                    FROM investigation_evidence
                    WHERE hypothesis_id = ?
                      AND stance = 'supports'
                      AND provenance = 'observed'
                    LIMIT 1
                    """,
                    (hypothesis_id,),
                ).fetchone()
                if supporting is None:
                    raise ValueError(
                        "A verified hypothesis requires at least one supporting "
                        "evidence item with observed provenance"
                    )
                contradiction_rows = conn.execute(
                    """
                    SELECT stance, provenance, content_json
                    FROM investigation_evidence
                    WHERE hypothesis_id = ?
                      AND stance = 'contradicts'
                    """,
                    (hypothesis_id,),
                ).fetchall()
                has_blocking_contradiction = False
                for evidence_row in contradiction_rows:
                    if evidence_row["provenance"] == "inferred":
                        continue
                    try:
                        content = json.loads(evidence_row["content_json"] or "{}")
                    except (TypeError, ValueError):
                        content = {}
                    if (
                        isinstance(content, dict)
                        and content.get("source") == "passive_verification"
                    ):
                        continue
                    has_blocking_contradiction = True
                    break
                if has_blocking_contradiction:
                    raise ValueError(
                        "A verified hypothesis requires resolving contradicting "
                        "observed or operator-supplied evidence"
                    )
            conn.execute(
                """
                UPDATE investigation_hypotheses
                SET status = ?, updated_by = ?, updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (status, updated_by, updated_at.isoformat(), hypothesis_id),
            )
        detail = self.get_hypothesis(hypothesis_id)
        if detail is None:
            raise RuntimeError("Updated hypothesis could not be reloaded")
        return detail

    def record_verification(
        self,
        hypothesis_id: str,
        *,
        verifier: str,
        verdict: str,
        method: str,
        checked_observation_ids: list[str],
        evidence_digest: str,
        summary: str,
    ) -> VerificationRecord:
        verification_id = str(uuid4())
        created_at = datetime.now(timezone.utc)
        with database.connect() as conn:
            hypothesis = conn.execute(
                "SELECT session_id FROM investigation_hypotheses "
                "WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hypothesis is None:
                raise LookupError("Hypothesis not found")
            conn.execute(
                """
                INSERT INTO investigation_hypothesis_verifications (
                    verification_id, session_id, hypothesis_id, verifier,
                    verdict, method, checked_observation_ids_json,
                    evidence_digest, summary, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    verification_id,
                    hypothesis["session_id"],
                    hypothesis_id,
                    verifier,
                    verdict,
                    method,
                    json.dumps(checked_observation_ids, ensure_ascii=False),
                    evidence_digest,
                    summary[:500],
                    created_at.isoformat(),
                ),
            )
        return VerificationRecord(
            verification_id=verification_id,
            session_id=hypothesis["session_id"],
            hypothesis_id=hypothesis_id,
            verifier=verifier,
            verdict=verdict,
            method=method,
            checked_observation_ids=checked_observation_ids,
            evidence_digest=evidence_digest,
            summary=summary[:500],
            created_at=created_at,
        )

    def add_evidence(
        self,
        hypothesis_id: str,
        data: EvidenceCreate,
        *,
        recorded_by: str,
    ) -> EvidenceRecord:
        evidence_id = str(uuid4())
        created_at = datetime.now(timezone.utc)
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            hypothesis = conn.execute(
                "SELECT session_id FROM investigation_hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hypothesis is None:
                raise LookupError("Hypothesis not found")
            session_id = hypothesis["session_id"]
            if data.observation_id is not None:
                observation = conn.execute(
                    "SELECT session_id FROM investigation_observations WHERE observation_id = ?",
                    (data.observation_id,),
                ).fetchone()
                if observation is None:
                    raise ValueError("Linked observation not found")
                if observation["session_id"] != session_id:
                    raise ValueError(
                        "Linked observation belongs to a different session"
                    )
            conn.execute(
                """
                INSERT INTO investigation_evidence (
                    evidence_id, session_id, hypothesis_id, observation_id,
                    kind, stance, provenance, summary, content_json,
                    recorded_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    session_id,
                    hypothesis_id,
                    data.observation_id,
                    data.kind,
                    data.stance,
                    data.provenance,
                    data.summary,
                    json.dumps(
                        data.content,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                    recorded_by,
                    created_at.isoformat(),
                ),
            )
        return EvidenceRecord(
            evidence_id=evidence_id,
            session_id=session_id,
            hypothesis_id=hypothesis_id,
            observation_id=data.observation_id,
            kind=data.kind,
            stance=data.stance,
            provenance=data.provenance,
            summary=data.summary,
            content=data.content,
            recorded_by=recorded_by,
            created_at=created_at,
        )


investigation_memory = InvestigationMemory()
