"""Deterministic research engines built on Investigation Memory.

Stages 4-8 of the roadmap: Discovery, Hypothesis, multi-specialist critique,
evidence verification summaries, and a bounded Research Loop.

These engines never change hypothesis status, never verify a hypothesis, and
never contact a target. They only read stored memory and add records through
the same scoped, redacting Investigation Memory service.
"""

import hashlib
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from app.core.scope import configured_scope_domains
from app.models.investigation import (
    EvidenceCreate,
    Hypothesis,
    HypothesisCreate,
)
from app.models.research import (
    DebateCritique,
    DebateResult,
    EvidenceCheck,
    FeatureArea,
    HypothesisGenerationResult,
    LoopPlan,
    LoopStepResult,
    SiteMap,
    SitePage,
    VerificationFlag,
    VerificationSummary,
)
from app.services.investigation_memory import (
    ALLOWED_STATUS_TRANSITIONS,
    InvestigationMemory,
    investigation_memory,
)
from app.services.passive_analysis import PassiveAnalysisEngine


MAX_GENERATED_HYPOTHESES = 30
MAX_UNEXPLORED_PATHS = 100

AREA_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("authentication", ("login", "signin", "sign-in", "logout", "password", "reset", "mfa", "otp")),
    ("registration", ("register", "signup", "sign-up", "invite")),
    ("support", ("support", "ticket", "help", "contact", "receipt", "order")),
    ("upload", ("upload", "attachment", "avatar", "document")),
    ("payment", ("pay", "payment", "checkout", "billing", "invoice", "cart")),
    ("admin", ("admin", "manage", "internal", "settings")),
    ("api", ("/api", "graphql", "swagger", "openapi")),
    ("dashboard", ("dashboard", "account", "profile")),
)

FILE_HINTS = ("upload", "receipt", "avatar", "attachment", "document", "photo", "image")
CLIENT_CONTROLLED_FIELDS = ("price", "amount", "total", "discount", "role", "user_id", "balance")
IGNORED_QUERY_KEYS = {"utm_source", "utm_medium", "utm_campaign", "lang", "page"}

SENSITIVE_PATH_RULES: tuple[tuple[str, tuple[str, ...], str, str, str], ...] = (
    (
        "authorization",
        ("/admin", "/dashboard", "/internal", "/manage"),
        "Privileged area {path} may be reachable without an authorization check",
        "An observed page or form points to the privileged area {path}; access controls were not tested.",
        "Check access to {path} with different roles, including an unauthenticated session.",
    ),
    (
        "information_disclosure",
        (".env", ".git", "backup", "debug", "swagger", "api-docs", "/actuator"),
        "Exposed path {path} may disclose sensitive information",
        "An observed reference points to {path}, a path that often exposes configuration, source, or debug data.",
        "Fetch {path} only inside the authorized scope and confirm whether it returns sensitive data.",
    ),
)

CATEGORY_FOCUS: dict[str, tuple[str, str]] = {
    "authentication": ("authentication_reviewer", "review session handling, credential policy, MFA and lockout behavior."),
    "authorization": ("authorization_reviewer", "review object ownership checks, role boundaries and direct object references."),
    "input_validation": ("input_reviewer", "review server-side validation, encoding and output escaping for the named input."),
    "file_handling": ("file_reviewer", "review accepted extensions, MIME checks, storage location and public retrieval of uploads."),
    "business_logic": ("logic_reviewer", "review whether the server trusts client-controlled values and enforces the intended workflow."),
    "api_security": ("api_reviewer", "review API authentication, object-level authorization and rate limits."),
    "configuration": ("config_reviewer", "review headers, TLS, debug flags and default credentials."),
    "information_disclosure": ("disclosure_reviewer", "confirm whether the exposed resource leaks data that is not meant to be public."),
}


def _path_of(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def _classify_area(text: str) -> str:
    lowered = text.lower()
    for area, needles in AREA_RULES:
        if any(needle in lowered for needle in needles):
            return area
    return "general"


def _all_observations(memory: InvestigationMemory, session_id: str):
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
    return items


def _all_hypotheses(memory: InvestigationMemory, session_id: str) -> list[Hypothesis]:
    first = memory.list_hypotheses(session_id, limit=100, offset=0)
    if first is None:
        raise LookupError("Investigation session not found")
    items = list(first)
    batch = first
    offset = 100
    while len(batch) == 100 and offset <= 10000:
        batch = memory.list_hypotheses(session_id, limit=100, offset=offset) or []
        items.extend(batch)
        offset += 100
    return items


def _allowed_hosts(observations) -> set[str]:
    try:
        return configured_scope_domains()
    except ValueError:
        return {obs.target for obs in observations}


class DiscoveryEngine:
    """Build a bounded site and feature map from stored observations."""

    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def build_site_map(self, session_id: str) -> SiteMap:
        observations = _all_observations(self._memory, session_id)
        pages: dict[str, dict] = {}
        forms: list[dict] = []
        links: list[str] = []

        for obs in observations:
            if obs.kind == "page":
                url = str(obs.data.get("url") or "").strip()
                if not url:
                    continue
                pages.setdefault(
                    url,
                    {"title": str(obs.data.get("title") or "")[:200], "forms": 0},
                )
                raw_links = obs.data.get("links") or []
                if isinstance(raw_links, list):
                    links.extend(str(link) for link in raw_links)
            elif obs.kind == "form":
                forms.append(
                    {
                        "url": str(obs.data.get("url") or ""),
                        "action": str(obs.data.get("action") or ""),
                        "fields": obs.data.get("fields") or [],
                    }
                )

        for form in forms:
            page = pages.get(form["url"])
            if page is not None:
                page["forms"] += 1

        explored_paths = sorted({_path_of(url) for url in pages})
        form_actions = sorted({form["action"] for form in forms if form["action"]})
        allowed = _allowed_hosts(observations)

        unexplored: list[str] = []
        seen: set[str] = set()
        for link in links:
            try:
                parts = urlsplit(link)
            except ValueError:
                continue
            if parts.scheme.lower() not in {"http", "https"}:
                continue
            if (parts.hostname or "").lower() not in allowed:
                continue
            path = parts.path or "/"
            if path in explored_paths or path in seen:
                continue
            seen.add(path)
            unexplored.append(path)
            if len(unexplored) >= MAX_UNEXPLORED_PATHS:
                break

        area_paths: dict[str, set[str]] = {}
        for url, info in pages.items():
            area = _classify_area(f"{_path_of(url)} {info['title']} {url}")
            area_paths.setdefault(area, set()).add(_path_of(url))
        for form in forms:
            fields = " ".join(
                f"{field.get('name', '')} {field.get('type', '')}"
                for field in form["fields"]
                if isinstance(field, dict)
            )
            area = _classify_area(f"{_path_of(form['action'])} {fields}")
            target = form["action"] or form["url"]
            if target:
                area_paths.setdefault(area, set()).add(_path_of(target))

        return SiteMap(
            session_id=session_id,
            pages=[
                SitePage(url=url, title=info["title"], forms=info["forms"])
                for url, info in sorted(pages.items())
            ],
            explored_paths=explored_paths,
            unexplored_paths=sorted(unexplored),
            form_actions=form_actions,
            feature_areas=[
                FeatureArea(area=area, paths=sorted(paths))
                for area, paths in sorted(area_paths.items())
            ],
        )


@dataclass(frozen=True)
class LegacyRuleCitation:
    observation_id: str
    target: str
    location: str
    excerpt: str
    page_url: str | None = None


@dataclass
class _LegacyHypothesisCandidate:
    data: HypothesisCreate
    rule_id: str
    citations: tuple[LegacyRuleCitation, ...]


class HypothesisEngine:
    """Generate deterministic, unverified hypotheses from stored observations."""

    ORIGIN = "legacy-hypothesis-engine"
    EVIDENCE_KIND = "http_response"

    def __init__(
        self,
        memory: InvestigationMemory | None = None,
        discovery: DiscoveryEngine | None = None,
    ) -> None:
        self._memory = memory or investigation_memory
        self._discovery = discovery or DiscoveryEngine(self._memory)

    @staticmethod
    def _fingerprint(candidate: _LegacyHypothesisCandidate) -> str:
        primary = candidate.citations[0]
        raw = "|".join(
            (
                candidate.rule_id,
                primary.target,
                primary.location,
                primary.excerpt,
            )
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]

    def _add_citation_evidence(
        self,
        hypothesis_id: str,
        candidate: _LegacyHypothesisCandidate,
        *,
        recorded_by: str,
    ) -> None:
        for citation in candidate.citations[:3]:
            label = citation.page_url or citation.target
            self._memory.add_evidence(
                hypothesis_id,
                EvidenceCreate(
                    observation_id=citation.observation_id,
                    kind=self.EVIDENCE_KIND,
                    stance="supports",
                    provenance="observed",
                    summary=(
                        f"Observed citation for {candidate.rule_id} at "
                        f"{label} ({citation.location})"
                    )[:500],
                    content={
                        "source": "legacy_hypothesis",
                        "rule_id": candidate.rule_id,
                        "location": citation.location,
                        "excerpt": citation.excerpt[:240],
                        "page_url": citation.page_url,
                        "target": citation.target,
                    },
                ),
                recorded_by=recorded_by,
            )

    def generate(
        self,
        session_id: str,
        *,
        created_by: str,
    ) -> HypothesisGenerationResult:
        observations = _all_observations(self._memory, session_id)
        self._discovery.build_site_map(session_id)

        candidates: list[_LegacyHypothesisCandidate] = []
        seen_titles: set[str] = set()

        def add(
            category: str,
            title: str,
            description: str,
            rationale: str,
            required_evidence: str,
            confidence: int,
            *,
            rule_id: str,
            citations: list[LegacyRuleCitation],
        ) -> None:
            title = title[:200]
            key = title.strip().lower()
            if key in seen_titles:
                return
            valid_citations = tuple(
                citation
                for citation in citations
                if citation.observation_id and citation.location
            )
            if not valid_citations:
                return
            seen_titles.add(key)
            candidates.append(
                _LegacyHypothesisCandidate(
                    data=HypothesisCreate(
                        category=category,
                        title=title,
                        description=description[:2000],
                        rationale=rationale[:2000],
                        required_evidence=required_evidence[:1000],
                        confidence=confidence,
                    ),
                    rule_id=rule_id,
                    citations=valid_citations,
                )
            )

        allowed = _allowed_hosts(observations)
        query_params: dict[tuple[str, str], tuple[str, str, str, str]] = {}
        sensitive_paths: dict[tuple[str, str], tuple[str, str, str, str]] = {}
        for obs in observations:
            data = obs.data
            if obs.kind == "form":
                action = str(data.get("action") or data.get("url") or "")
                method = str(data.get("method") or "get").lower()
                path = _path_of(action)
                page_url = str(data.get("url") or action)
                fields = [item for item in (data.get("fields") or []) if isinstance(item, dict)]
                names = [str(item.get("name") or "") for item in fields]
                types = [str(item.get("type") or "").lower() for item in fields]
                description = (
                    f"Observed {method.upper()} form for {path} with fields: "
                    f"{', '.join(name or '(unnamed)' for name in names[:12]) or '(none)'}."
                )
                lowered_names = " ".join(names).lower()
                form_citation = LegacyRuleCitation(
                    observation_id=obs.observation_id,
                    target=obs.target,
                    location=f"form:{method.upper()} {path}",
                    excerpt=description[:240],
                    page_url=page_url or None,
                )

                if any(kind == "file" for kind in types) or any(
                    hint in lowered_names for hint in FILE_HINTS
                ):
                    add(
                        "file_handling",
                        f"File upload at {path} may accept unsafe or publicly readable files",
                        description,
                        f"The form at {path} accepts file input; the page shows only field names and types, so server-side validation is unknown.",
                        "Observe upload responses for different file types and sizes, and check whether uploaded files are served back publicly.",
                        25,
                        rule_id="legacy.file_upload",
                        citations=[form_citation],
                    )
                if "password" in types:
                    add(
                        "authentication",
                        f"Authentication form at {path} may lack abuse protections",
                        description,
                        f"The form at {path} collects a password; nothing in the stored page structure shows rate limiting, lockout, or MFA.",
                        "Check rate limiting, account lockout, MFA, and whether error messages allow user enumeration.",
                        20,
                        rule_id="legacy.auth_form",
                        citations=[form_citation],
                    )
                if method == "post" and not any(
                    "csrf" in name.lower() or "token" in name.lower() for name in names
                ):
                    add(
                        "authorization",
                        f"POST form at {path} may not verify request origin",
                        description,
                        f"The observed POST form at {path} has no visible anti-CSRF token field; absence in the HTML does not prove the server lacks protection.",
                        "Check whether the endpoint rejects requests without a valid session-bound token or matching Origin header.",
                        15,
                        rule_id="legacy.post_form_no_csrf_token",
                        citations=[form_citation],
                    )
                for name in names:
                    if any(hint in name.lower() for hint in CLIENT_CONTROLLED_FIELDS):
                        add(
                            "business_logic",
                            f"Form at {path} sends client-controlled '{name}'",
                            description,
                            f"The form at {path} includes a '{name}' field that a client can change before submission.",
                            f"Compare server behavior when '{name}' is changed to unexpected values.",
                            20,
                            rule_id="legacy.client_controlled_field",
                            citations=[
                                LegacyRuleCitation(
                                    observation_id=obs.observation_id,
                                    target=obs.target,
                                    location=f"form:{method.upper()} {path}#field:{name}",
                                    excerpt=(
                                        f"Observed form at {path} includes field '{name}'"
                                    )[:240],
                                    page_url=page_url or None,
                                )
                            ],
                        )
                        break
            elif obs.kind == "page":
                page_url = str(data.get("url") or "")
                for link in data.get("links") or []:
                    if not isinstance(link, str):
                        continue
                    try:
                        parts = urlsplit(link)
                    except ValueError:
                        continue
                    if parts.scheme.lower() not in {"http", "https"}:
                        continue
                    if (parts.hostname or "").lower() not in allowed:
                        continue
                    path = parts.path or "/"
                    lowered = f"{path}?{parts.query}".lower()
                    for category, needles, _, _, _ in SENSITIVE_PATH_RULES:
                        if any(needle in lowered for needle in needles):
                            sensitive_paths.setdefault(
                                (category, path),
                                (obs.observation_id, obs.target, page_url, link),
                            )
                    for key, _ in parse_qsl(parts.query, keep_blank_values=True):
                        key = key.lower()
                        if key and key not in IGNORED_QUERY_KEYS:
                            query_params.setdefault(
                                (path, key),
                                (obs.observation_id, obs.target, page_url, link),
                            )

        for (category, path), (obs_id, target, page_url, link) in sorted(
            sensitive_paths.items()
        )[:10]:
            rule = next(item for item in SENSITIVE_PATH_RULES if item[0] == category)
            add(
                category,
                rule[2].format(path=path),
                f"Page {page_url} links to {path}.",
                rule[3].format(path=path),
                rule[4].format(path=path),
                20,
                rule_id=f"legacy.sensitive_path.{category}",
                citations=[
                    LegacyRuleCitation(
                        observation_id=obs_id,
                        target=target,
                        location=f"link:{path}",
                        excerpt=f"Observed link {link}"[:240],
                        page_url=page_url or None,
                    )
                ],
            )
        for (path, key), (obs_id, target, page_url, link) in sorted(
            query_params.items()
        )[:10]:
            add(
                "input_validation",
                f"Query parameter '{key}' on {path} may not be validated",
                f"Page {page_url} links to {path} with parameter '{key}'.",
                f"A link observed on {page_url} passes '{key}' to {path}; the server-side handling of the value is unknown.",
                f"Observe how changing '{key}' affects the response, errors, and access to other records.",
                15,
                rule_id="legacy.query_parameter",
                citations=[
                    LegacyRuleCitation(
                        observation_id=obs_id,
                        target=target,
                        location=f"link:{path}?{key}",
                        excerpt=f"Observed link with parameter '{key}': {link}"[:240],
                        page_url=page_url or None,
                    )
                ],
            )

        ordered = sorted(
            candidates, key=lambda item: (-item.data.confidence, item.data.title)
        )[:MAX_GENERATED_HYPOTHESES]
        existing_hypotheses = _all_hypotheses(self._memory, session_id)
        existing_titles = {
            hypothesis.title.strip().lower() for hypothesis in existing_hypotheses
        }
        existing_fingerprints = {
            hypothesis.fingerprint
            for hypothesis in existing_hypotheses
            if hypothesis.fingerprint
        }
        created: list[Hypothesis] = []
        skipped = 0
        for candidate in ordered:
            key = candidate.data.title.strip().lower()
            fingerprint = self._fingerprint(candidate)
            if key in existing_titles or fingerprint in existing_fingerprints:
                skipped += 1
                continue
            hypothesis = self._memory.create_hypothesis(
                session_id,
                candidate.data,
                created_by=created_by,
                rule_id=candidate.rule_id,
                origin=self.ORIGIN,
                fingerprint=fingerprint,
            )
            self._add_citation_evidence(
                hypothesis.hypothesis_id,
                candidate,
                recorded_by=created_by,
            )
            created.append(hypothesis)
            existing_titles.add(key)
            existing_fingerprints.add(fingerprint)
        return HypothesisGenerationResult(
            session_id=session_id,
            created=created,
            skipped_duplicates=skipped,
        )


class HypothesisDebate:
    """Rule-based specialist critique. It never verifies or reclassifies."""

    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    def run(self, hypothesis_id: str, *, recorded_by: str) -> DebateResult:
        detail = self._memory.get_hypothesis(hypothesis_id)
        if detail is None:
            raise LookupError("Hypothesis not found")

        evidence = detail.evidence
        existing_keys: set[tuple[str, str]] = set()
        for item in evidence:
            content = item.content if isinstance(item.content, dict) else {}
            if content.get("source") == "hypothesis_debate":
                existing_keys.add((str(content.get("specialist")), item.summary))

        requests: list[tuple[str, str, str, dict]] = []
        specialist, focus = CATEGORY_FOCUS.get(
            detail.category,
            ("general_reviewer", "review the hypothesis against observed evidence and business context."),
        )
        requests.append((specialist, "context", f"{specialist}: {focus}", {"category": detail.category}))

        observed_support = any(
            item.stance == "supports" and item.provenance == "observed" for item in evidence
        )
        any_support = any(item.stance == "supports" for item in evidence)
        if not evidence:
            requests.append(
                (
                    "evidence_skeptic",
                    "context",
                    "evidence_skeptic: no evidence is recorded yet; the hypothesis stays an unverified suspicion.",
                    {},
                )
            )
        elif not observed_support and any_support:
            requests.append(
                (
                    "evidence_skeptic",
                    "context",
                    "evidence_skeptic: supporting evidence is not observed; treat the finding as an unverified claim.",
                    {},
                )
            )
        elif observed_support:
            requests.append(
                (
                    "evidence_skeptic",
                    "context",
                    "evidence_skeptic: observed supporting evidence exists; check alternative explanations before confirming.",
                    {},
                )
            )

        contradictions = [item.summary for item in evidence if item.stance == "contradicts"]
        if contradictions:
            summary = (
                "contradiction_reviewer: contradicting evidence must be resolved "
                "before confirmation: " + "; ".join(contradictions[:3])
            )
            requests.append(
                (
                    "contradiction_reviewer",
                    "contradicts",
                    summary[:500],
                    {"contradicting_count": len(contradictions)},
                )
            )
        if detail.status == "verified":
            requests.append(
                (
                    "verification_reviewer",
                    "context",
                    "verification_reviewer: this hypothesis is marked verified; report it as a verified finding, not a confirmed exploit.",
                    {},
                )
            )

        critiques: list[DebateCritique] = []
        for name, stance, summary, extra in requests:
            summary = summary[:500]
            key = (name, summary)
            if key in existing_keys:
                continue
            content = {
                "source": "hypothesis_debate",
                "specialist": name,
                "hypothesis_id": hypothesis_id,
                "status_at_debate": detail.status,
                **extra,
            }
            record = self._memory.add_evidence(
                hypothesis_id,
                EvidenceCreate(
                    kind="operator_note",
                    stance=stance,
                    provenance="inferred",
                    summary=summary,
                    content=content,
                ),
                recorded_by=recorded_by,
            )
            existing_keys.add(key)
            critiques.append(
                DebateCritique(
                    specialist=name,
                    stance=stance,
                    summary=record.summary,
                    evidence_id=record.evidence_id,
                )
            )

        disagreements = [
            critique.summary
            for critique in critiques
            if critique.stance == "contradicts" or critique.specialist == "evidence_skeptic"
        ]
        return DebateResult(
            hypothesis_id=hypothesis_id,
            status=detail.status,
            critiques=critiques,
            disagreements=disagreements,
        )


class EvidenceVerification:
    """Summarize verification state and surface review flags. Never changes status."""

    def __init__(self, memory: InvestigationMemory | None = None) -> None:
        self._memory = memory or investigation_memory

    @staticmethod
    def _is_passive_recheck(item) -> bool:
        return (
            isinstance(item.content, dict)
            and item.content.get("source") == "passive_verification"
        )

    def _observation_ids_valid(
        self, session_id: str, observation_ids: list[str]
    ) -> bool:
        if not observation_ids:
            return False
        for observation_id in observation_ids:
            observation = self._memory.get_observation(observation_id)
            if observation is None or observation.session_id != session_id:
                return False
        return True

    def _classify_evidence(self, detail) -> tuple[list[EvidenceCheck], dict]:
        checks: list[EvidenceCheck] = []
        linked: list[str] = []
        unlinked: list[str] = []
        operator_claims: list[str] = []
        inferred: list[str] = []
        substantiated_contradictions: list[str] = []
        inferred_contradictions: list[str] = []

        for item in detail.evidence:
            content = item.content if isinstance(item.content, dict) else {}
            observation_state = "unlinked"
            classification = "unlinked_observation_claim"

            if item.provenance == "inferred":
                observation_state = "unlinked"
                classification = "inference"
                inferred.append(item.summary)
                if item.stance == "contradicts":
                    inferred_contradictions.append(item.summary)
            elif item.provenance == "operator_supplied":
                observation_state = "unlinked"
                classification = "operator_claim"
                operator_claims.append(item.summary)
            else:
                if item.observation_id:
                    observation = self._memory.get_observation(item.observation_id)
                    if observation is None:
                        observation_state = "missing"
                    elif observation.session_id != detail.session_id:
                        observation_state = "session_mismatch"
                    else:
                        observation_state = "linked"
                        classification = "observation"
                elif self._is_passive_recheck(item):
                    checked_ids = content.get("checked_observation_ids")
                    if isinstance(checked_ids, list) and self._observation_ids_valid(
                        detail.session_id,
                        [str(value) for value in checked_ids],
                    ):
                        observation_state = "verified_recheck"
                        classification = "observation"

                if classification == "observation":
                    linked.append(item.summary)
                else:
                    unlinked.append(item.summary)

            blocking_contradiction = (
                item.stance == "contradicts"
                and item.provenance != "inferred"
                and not self._is_passive_recheck(item)
            )
            if blocking_contradiction:
                substantiated_contradictions.append(item.summary)

            checks.append(
                EvidenceCheck(
                    evidence_id=item.evidence_id,
                    kind=item.kind,
                    stance=item.stance,
                    provenance=item.provenance,
                    summary=item.summary,
                    observation_id=item.observation_id,
                    observation_state=observation_state,
                    classification=classification,
                    blocking_contradiction=blocking_contradiction,
                )
            )
        return checks, {
            "linked": linked,
            "unlinked": unlinked,
            "operator_claims": operator_claims,
            "inferred": inferred,
            "substantiated_contradictions": substantiated_contradictions,
            "inferred_contradictions": inferred_contradictions,
        }

    def summarize(self, hypothesis_id: str) -> VerificationSummary:
        detail = self._memory.get_hypothesis(hypothesis_id)
        if detail is None:
            raise LookupError("Hypothesis not found")

        evidence = detail.evidence
        provenance_counts = {"observed": 0, "operator_supplied": 0, "inferred": 0}
        stance_counts = {"supports": 0, "contradicts": 0, "context": 0}
        for item in evidence:
            provenance_counts[item.provenance] = provenance_counts.get(item.provenance, 0) + 1
            stance_counts[item.stance] = stance_counts.get(item.stance, 0) + 1

        checks, groups = self._classify_evidence(detail)
        linked_observations = groups["linked"]
        unlinked_observations = groups["unlinked"]
        operator_claims = groups["operator_claims"]
        inferences = groups["inferred"]
        substantiated_contradictions = groups["substantiated_contradictions"]
        inferred_contradictions = groups["inferred_contradictions"]

        observed_support = any(
            item.provenance == "observed"
            and item.stance == "supports"
            and not (
                self._is_passive_recheck(item)
                and isinstance(item.content, dict)
                and item.content.get("verdict") == "failed"
            )
            for item in evidence
        )
        linked_support = any(
            check.provenance == "observed"
            and check.stance == "supports"
            and check.classification == "observation"
            for check in checks
        )
        has_blocking_contradiction = bool(substantiated_contradictions)
        can_verify = (
            "verified" in ALLOWED_STATUS_TRANSITIONS.get(detail.status, frozenset())
            and observed_support
            and not has_blocking_contradiction
        )

        flags: list[VerificationFlag] = []
        if detail.status == "verified" and not observed_support:
            flags.append(
                VerificationFlag(
                    code="verified_without_observed_support",
                    severity="critical",
                    message="Hypothesis is marked verified but has no observed supporting evidence.",
                )
            )
        if detail.status == "verified" and not linked_support:
            flags.append(
                VerificationFlag(
                    code="verified_without_linked_observation",
                    severity="warning",
                    message="Verified hypothesis has no observed supporting evidence linked to a stored observation or verification record.",
                )
            )
        if has_blocking_contradiction:
            flags.append(
                VerificationFlag(
                    code="contradicting_evidence_present",
                    severity="critical" if detail.status == "verified" else "warning",
                    message=f"{len(substantiated_contradictions)} contradicting evidence item(s) require review.",
                )
            )
        if inferred_contradictions:
            flags.append(
                VerificationFlag(
                    code="inferred_contradiction_present",
                    severity="info",
                    message=(
                        f"{len(inferred_contradictions)} inferred critique(s) question this "
                        "hypothesis; inferred text is not observed evidence."
                    ),
                )
            )
        if unlinked_observations:
            flags.append(
                VerificationFlag(
                    code="observed_evidence_without_linked_observation",
                    severity="warning",
                    message=(
                        f"{len(unlinked_observations)} observed claim(s) are not linked to "
                        "a stored observation and cannot be re-checked."
                    ),
                )
            )
        if not evidence:
            flags.append(
                VerificationFlag(
                    code="no_evidence",
                    severity="info",
                    message="No evidence is recorded for this hypothesis.",
                )
            )
        else:
            if not observed_support and detail.status != "verified":
                flags.append(
                    VerificationFlag(
                        code="unsupported_by_observed_evidence",
                        severity="info",
                        message="No observed supporting evidence exists yet; the hypothesis cannot be verified.",
                    )
                )
            if operator_claims:
                flags.append(
                    VerificationFlag(
                        code="operator_supplied_evidence_present",
                        severity="info",
                        message="Operator-supplied or imported evidence is unverified.",
                    )
                )
            if provenance_counts.get("inferred"):
                flags.append(
                    VerificationFlag(
                        code="inferred_evidence_present",
                        severity="info",
                        message="Inferred critique or analysis is not a fact.",
                    )
                )
        if detail.status == "inconclusive":
            flags.append(
                VerificationFlag(
                    code="inconclusive",
                    severity="info",
                    message="Hypothesis is marked inconclusive; more evidence is needed to decide.",
                )
            )

        return VerificationSummary(
            hypothesis_id=hypothesis_id,
            session_id=detail.session_id,
            status=detail.status,
            can_verify=can_verify,
            evidence_count=len(evidence),
            provenance_counts=provenance_counts,
            stance_counts=stance_counts,
            observations=[item.summary for item in evidence if item.provenance == "observed"],
            linked_observations=linked_observations,
            unlinked_observations=unlinked_observations,
            operator_claims=operator_claims,
            inferences=inferences,
            substantiated_contradictions=substantiated_contradictions,
            inferred_contradictions=inferred_contradictions,
            verified_findings=[detail.title] if detail.status == "verified" else [],
            evidence_checks=checks,
            flags=flags,
        )


class ResearchLoop:
    """Bounded research loop: Observe -> Hypothesize -> Debate -> Verify -> Decide.

    Progress is derived from persisted memory records, so a new loop instance
    resumes after a process restart without extra checkpoint state. Each
    explicit step performs at most one action. Generic hypotheses keep their
    status; only the Stage 4 passive verifier may change passive hypothesis
    status during a verify step. The loop pauses when the operator must review
    an inconsistency.
    """

    def __init__(
        self,
        memory: InvestigationMemory | None = None,
        discovery: DiscoveryEngine | None = None,
        hypotheses: HypothesisEngine | None = None,
        debate: HypothesisDebate | None = None,
        verification: EvidenceVerification | None = None,
        passive_analysis: PassiveAnalysisEngine | None = None,
    ) -> None:
        self._memory = memory or investigation_memory
        self._discovery = discovery or DiscoveryEngine(self._memory)
        self._hypotheses = hypotheses or HypothesisEngine(self._memory, self._discovery)
        self._debate = debate or HypothesisDebate(self._memory)
        self._verification = verification or EvidenceVerification(self._memory)
        self._passive = passive_analysis or PassiveAnalysisEngine(self._memory)

    def _pending_debate(self, hypotheses: list[Hypothesis]) -> list[Hypothesis]:
        pending: list[Hypothesis] = []
        for hypothesis in hypotheses:
            if hypothesis.origin == "passive-analysis":
                continue
            detail = self._memory.get_hypothesis(hypothesis.hypothesis_id)
            if detail is None:
                continue
            if not any(
                isinstance(item.content, dict)
                and item.content.get("source") == "hypothesis_debate"
                for item in detail.evidence
            ):
                pending.append(hypothesis)
        return pending

    @staticmethod
    def _passive_pending_verification(
        hypotheses: list[Hypothesis],
    ) -> list[Hypothesis]:
        from app.services.passive_rules import PASSIVE_RULE_PREFIXES

        pending: list[Hypothesis] = []
        for hypothesis in hypotheses:
            if (
                hypothesis.origin == "passive-analysis"
                and hypothesis.rule_id.startswith(PASSIVE_RULE_PREFIXES)
                and hypothesis.status in {"discovered", "under_review"}
            ):
                pending.append(hypothesis)
        return pending

    def _verification_blocker(self, hypotheses: list[Hypothesis]):
        for hypothesis in hypotheses:
            summary = self._verification.summarize(hypothesis.hypothesis_id)
            codes = {flag.code for flag in summary.flags}
            if "verified_without_observed_support" in codes:
                return summary, "A verified hypothesis lacks observed supporting evidence and needs operator review."
            if "contradicting_evidence_present" in codes:
                return summary, "Contradicting evidence needs operator review before verification."
        return None

    def plan(self, session_id: str) -> LoopPlan:
        observations = _all_observations(self._memory, session_id)
        if not observations:
            return LoopPlan(session_id=session_id, stage="observe", remaining_actions=["observe"])
        site_map = self._discovery.build_site_map(session_id)
        hypotheses = _all_hypotheses(self._memory, session_id)

        remaining: list[str] = []
        if not hypotheses:
            remaining.append("hypothesize")
        else:
            if self._pending_debate(hypotheses):
                remaining.append("debate")
            if self._verification_blocker(hypotheses) is not None:
                remaining.append("verify")
            elif self._passive_pending_verification(hypotheses):
                remaining.append("verify")
            elif any(
                self._verification.summarize(item.hypothesis_id).can_verify
                for item in hypotheses
            ):
                remaining.append("verify")
        if site_map.unexplored_paths:
            remaining.append("observe_next")
        remaining.append("decide")
        return LoopPlan(
            session_id=session_id,
            stage=remaining[0],
            remaining_actions=remaining,
            unexplored_paths=site_map.unexplored_paths,
        )

    @staticmethod
    def _origin(site_map: SiteMap) -> str:
        if not site_map.pages:
            return ""
        parts = urlsplit(site_map.pages[0].url)
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}"
        return ""

    def step(self, session_id: str, *, principal: str) -> LoopStepResult:
        observations = _all_observations(self._memory, session_id)
        if not observations:
            return LoopStepResult(
                session_id=session_id,
                action="observe",
                outcome="blocked",
                detail="Record at least one scoped page observation before starting the research loop.",
            )
        site_map = self._discovery.build_site_map(session_id)
        hypotheses = _all_hypotheses(self._memory, session_id)

        if not hypotheses:
            passive_result = self._passive.analyze(
                session_id, recorded_by=principal
            )
            generated = self._hypotheses.generate(session_id, created_by=principal)
            created_ids = [
                item.hypothesis_id for item in passive_result.created
            ] + [
                item.hypothesis_id for item in generated.created
            ]
            if created_ids:
                return LoopStepResult(
                    session_id=session_id,
                    action="hypothesize",
                    outcome="action_taken",
                    detail=(
                        f"Generated {len(passive_result.created)} passive hypothesis(es) "
                        f"and {len(generated.created)} generic hypothesis(es) from observations."
                    ),
                    created_hypothesis_ids=created_ids,
                )
            return LoopStepResult(
                session_id=session_id,
                action="hypothesize",
                outcome="blocked",
                detail="No hypothesis rule matched the current observations; record more pages or add a hypothesis manually.",
            )

        pending = self._pending_debate(hypotheses)
        if pending:
            target = pending[0]
            result = self._debate.run(target.hypothesis_id, recorded_by=principal)
            if result.critiques:
                return LoopStepResult(
                    session_id=session_id,
                    action="debate",
                    outcome="action_taken",
                    detail=f"Recorded {len(result.critiques)} specialist critique(s) for '{target.title}'.",
                    hypothesis_id=target.hypothesis_id,
                    critique_evidence_ids=[item.evidence_id for item in result.critiques],
                )

        blocker = self._verification_blocker(hypotheses)
        if blocker is not None:
            summary, detail_text = blocker
            return LoopStepResult(
                session_id=session_id,
                action="verify",
                outcome="blocked",
                detail=detail_text,
                hypothesis_id=summary.hypothesis_id,
                verification=summary,
            )

        passive_pending = self._passive_pending_verification(hypotheses)
        if passive_pending:
            target = passive_pending[0]
            result = self._passive.verify_hypothesis(
                target.hypothesis_id, recorded_by=principal
            )
            summary = self._verification.summarize(target.hypothesis_id)
            return LoopStepResult(
                session_id=session_id,
                action="verify",
                outcome="action_taken",
                detail=(
                    f"Passive verifier returned '{result.verdict}' for "
                    f"{result.rule_id} and moved the hypothesis to "
                    f"'{result.status}'."
                ),
                hypothesis_id=target.hypothesis_id,
                verification=summary,
            )

        for hypothesis in hypotheses:
            summary = self._verification.summarize(hypothesis.hypothesis_id)
            if summary.can_verify:
                return LoopStepResult(
                    session_id=session_id,
                    action="verify",
                    outcome="action_taken",
                    detail=(
                        f"Hypothesis '{hypothesis.title}' has observed supporting evidence and is "
                        "ready for operator verification; status is unchanged by the loop."
                    ),
                    hypothesis_id=hypothesis.hypothesis_id,
                    verification=summary,
                )

        if site_map.unexplored_paths:
            path = site_map.unexplored_paths[0]
            target_url = f"{self._origin(site_map)}{path}"
            return LoopStepResult(
                session_id=session_id,
                action="observe_next",
                outcome="action_taken",
                detail=f"Next scoped path to observe: {target_url}",
                target_url=target_url,
            )

        counts: dict[str, int] = {}
        for hypothesis in hypotheses:
            counts[hypothesis.status] = counts.get(hypothesis.status, 0) + 1
        summary_text = ", ".join(f"{status} {count}" for status, count in sorted(counts.items()))
        return LoopStepResult(
            session_id=session_id,
            action="decide",
            outcome="completed",
            detail=(
                "Loop complete for now. Hypothesis status counts: "
                f"{summary_text}. No unexplored in-scope paths remain."
            ),
        )


discovery_engine = DiscoveryEngine()
hypothesis_engine = HypothesisEngine()
hypothesis_debate = HypothesisDebate()
evidence_verification = EvidenceVerification()
research_loop = ResearchLoop()
