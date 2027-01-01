"""Lifecycle and integration service for the Active Testing Engine."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.active_testing.models import (
    ALLOWED_STATUS_TRANSITIONS,
    ActiveTest,
    ActiveTestApprovalRequest,
    ActiveTestAudit,
    ActiveTestCancelRequest,
    ActiveTestCreate,
    ActiveTestProposal,
    ActiveTestUpdate,
)
from app.active_testing.policy import (
    ActiveTestingPolicyGate,
    PolicyDeniedError,
)
from app.active_testing.store import ActiveTestStore, active_test_store
from app.services.browser_research import normalize_scoped_url
from app.services.investigation_memory import InvestigationMemory, investigation_memory


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def compute_plan_digest(payload: dict) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ActiveTestingError(ValueError):
    """Base error for rejected active-testing operations."""


class ActiveTestNotFoundError(LookupError):
    pass


class ActiveTestStateError(ActiveTestingError):
    pass


class ActiveTestAuthorizationError(ActiveTestingError):
    pass


class ActiveTestEngine:
    """Operator-controlled active test lifecycle.

    Stage 1 implements definitions, immutable snapshots, approvals and audited
    lifecycle transitions. Network dispatch is added in later stages.
    """

    def __init__(
        self,
        store: ActiveTestStore | None = None,
        memory: InvestigationMemory | None = None,
        policy: ActiveTestingPolicyGate | None = None,
    ) -> None:
        self.store = store or active_test_store
        self.memory = memory or investigation_memory
        self.policy = policy or ActiveTestingPolicyGate(store=self.store)

    def _policy_check(self, test: ActiveTest, principal: str, *, phase: str) -> None:
        try:
            self.policy.evaluate_definition(test, principal, phase=phase)
        except PolicyDeniedError as exc:
            raise ActiveTestAuthorizationError(str(exc)) from exc

    def _audit(
        self,
        *,
        test_id: str | None,
        action: str,
        principal: str,
        decision: str,
        detail: dict | None = None,
    ) -> None:
        self.store.add_audit(
            audit_id=str(uuid4()),
            test_id=test_id,
            action=action,
            principal=principal,
            decision=decision,
            detail=detail or {},
            created_at=now_utc(),
        )

    def _normalize_definition_url(self, target_url: str) -> str:
        try:
            normalized, _ = normalize_scoped_url(target_url)
        except Exception as exc:
            raise ActiveTestAuthorizationError(str(exc)) from exc
        return normalized

    def _validate_hypothesis(self, session_id: str, hypothesis_id: str) -> None:
        # Use stored hypothesis and verify session ownership through memory.
        detail = self.memory.get_hypothesis(hypothesis_id)
        if detail is None:
            raise LookupError("Hypothesis not found")
        if detail.session_id != session_id:
            raise ActiveTestAuthorizationError(
                "Hypothesis does not belong to the requested session"
            )
        if detail.status in {"rejected", "inconclusive"}:
            raise ActiveTestAuthorizationError(
                "Rejected or inconclusive hypotheses cannot be actively tested"
            )
        has_observed_support = any(
            item.stance == "supports"
            and item.provenance == "observed"
            and item.observation_id is not None
            for item in detail.evidence
        )
        if not has_observed_support:
            raise ActiveTestAuthorizationError(
                "Active testing requires cited observed supporting evidence"
            )
        # Session must still exist and belong to the stored hypothesis.
        if self.memory.list_observations(session_id, limit=1, offset=0) is None:
            raise LookupError("Investigation session not found")

    def _build_test(
        self,
        *,
        session_id: str,
        data: ActiveTestCreate,
        principal: str,
        parent_test_id: str | None = None,
    ) -> ActiveTest:
        self._validate_hypothesis(session_id, data.hypothesis_id)
        normalized_url = self._normalize_definition_url(data.target_url)
        definition = data.model_dump()
        definition["target_url"] = normalized_url
        definition.pop("session_id", None)
        plan_digest = compute_plan_digest(definition)
        created_at = now_utc()
        return ActiveTest(
            test_id=str(uuid4()),
            session_id=session_id,
            hypothesis_id=data.hypothesis_id,
            category=data.category,
            title=data.title,
            purpose=data.purpose,
            expected_impact=data.expected_impact,
            target_url=normalized_url,
            method=data.method,
            parameter=data.parameter,
            request_limit=data.request_limit,
            timeout_seconds=data.timeout_seconds,
            max_response_bytes=data.max_response_bytes,
            status="draft",
            plan_digest=plan_digest,
            definition_version=1,
            parent_test_id=parent_test_id,
            created_by=principal,
            updated_by=principal,
            created_at=created_at,
            updated_at=created_at,
        )

    def create_test(self, session_id: str, data: ActiveTestCreate, principal: str) -> ActiveTest:
        try:
            test = self._build_test(
                session_id=session_id, data=data, principal=principal
            )
        except ActiveTestAuthorizationError:
            self._audit(
                test_id=None,
                action="authorization_decision",
                principal=principal,
                decision="deny",
                detail={
                    "phase": "definition_create",
                    "reason": "target_out_of_scope",
                    "target_url": data.target_url,
                },
            )
            raise
        self._policy_check(test, principal, phase="definition_create")
        self.store.insert_test(test)
        self._audit(
            test_id=test.test_id,
            action="definition_created",
            principal=principal,
            decision="allow",
            detail={
                "category": test.category,
                "target_url": test.target_url,
                "plan_digest": test.plan_digest,
                "status": "draft",
            },
        )
        return test

    def get_test(self, test_id: str) -> ActiveTest:
        test = self.store.get_test(test_id)
        if test is None:
            raise ActiveTestNotFoundError("Active test not found")
        return test

    def list_tests(
        self,
        *,
        session_id: str | None = None,
        status: str | None = None,
        category: str | None = None,
        limit: int = 100,
    ) -> list[ActiveTest]:
        return self.store.list_tests(
            session_id=session_id, status=status, category=category, limit=limit
        )

    def _transition(
        self,
        test: ActiveTest,
        new_status: str,
        *,
        principal: str,
        action: str,
        fields: dict | None = None,
        detail: dict | None = None,
    ) -> ActiveTest:
        allowed = ALLOWED_STATUS_TRANSITIONS.get(test.status, frozenset())
        if new_status not in allowed:
            self._audit(
                test_id=test.test_id,
                action=action,
                principal=principal,
                decision="deny",
                detail={
                    "from_status": test.status,
                    "to_status": new_status,
                    "reason": "invalid_transition",
                },
            )
            raise ActiveTestStateError(
                f"Cannot move active test from '{test.status}' to '{new_status}'"
            )
        update_fields = dict(fields or {})
        update_fields["status"] = new_status
        update_fields["updated_by"] = principal
        update_fields["updated_at"] = now_utc()
        self.store.update_test(test.test_id, update_fields)
        self._audit(
            test_id=test.test_id,
            action=action,
            principal=principal,
            decision="allow",
            detail={"from_status": test.status, "to_status": new_status, **(detail or {})},
        )
        return self.get_test(test.test_id)

    def update_test(self, test_id: str, data: ActiveTestUpdate, principal: str) -> ActiveTest:
        test = self.get_test(test_id)
        if test.status != "draft":
            self._audit(
                test_id=test.test_id,
                action="definition_updated",
                principal=principal,
                decision="deny",
                detail={"reason": "only_draft_can_be_modified", "status": test.status},
            )
            raise ActiveTestStateError(
                "Only draft active tests can be modified; create a retest for new approval"
            )
        if data.hypothesis_id != test.hypothesis_id:
            raise ActiveTestStateError("Hypothesis cannot be changed after creation")
        try:
            normalized_url = self._normalize_definition_url(data.target_url)
        except ActiveTestAuthorizationError:
            self._audit(
                test_id=test.test_id,
                action="authorization_decision",
                principal=principal,
                decision="deny",
                detail={
                    "phase": "definition_update",
                    "reason": "target_out_of_scope",
                    "target_url": data.target_url,
                },
            )
            raise
        definition = data.model_dump()
        definition["target_url"] = normalized_url
        plan_digest = compute_plan_digest(definition)
        new_version = test.definition_version + 1
        fields = {
            "category": data.category,
            "title": data.title,
            "purpose": data.purpose,
            "expected_impact": data.expected_impact,
            "target_url": normalized_url,
            "method": data.method,
            "parameter": data.parameter,
            "request_limit": data.request_limit,
            "timeout_seconds": data.timeout_seconds,
            "max_response_bytes": data.max_response_bytes,
            "plan_digest": plan_digest,
            "definition_version": new_version,
            "updated_by": principal,
            "updated_at": now_utc(),
        }
        candidate = test.model_copy(update=fields)
        self._policy_check(candidate, principal, phase="definition_update")
        self.store.update_test(test_id, fields)
        self._audit(
            test_id=test.test_id,
            action="definition_updated",
            principal=principal,
            decision="allow",
            detail={
                "definition_version": new_version,
                "plan_digest": plan_digest,
            },
        )
        return self.get_test(test_id)

    def submit_for_approval(self, test_id: str, principal: str) -> ActiveTest:
        test = self.get_test(test_id)
        self._policy_check(test, principal, phase="approval_submission")
        self._audit(
            test_id=test.test_id,
            action="authorization_decision",
            principal=principal,
            decision="allow" if test.status == "draft" else "deny",
            detail={
                "reason": "submit_for_approval",
                "plan_digest": test.plan_digest,
                "definition_version": test.definition_version,
            },
        )
        return self._transition(
            test,
            "pending_approval",
            principal=principal,
            action="submitted_for_approval",
            fields={"stop_reason": None, "last_error": None},
        )

    def approve_test(
        self,
        test_id: str,
        principal: str,
        request: ActiveTestApprovalRequest | None = None,
    ) -> ActiveTest:
        test = self.get_test(test_id)
        if test.status == "pending_approval":
            self._policy_check(test, principal, phase="approval_decision")
        if test.status != "pending_approval":
            self._audit(
                test_id=test.test_id,
                action="approval_decision",
                principal=principal,
                decision="deny",
                detail={"reason": "not_pending_approval", "status": test.status},
            )
            raise ActiveTestAuthorizationError(
                "Only pending_approval active tests can be approved"
            )
        current_digest = compute_plan_digest(test.definition_payload())
        if current_digest != test.plan_digest:
            self._audit(
                test_id=test.test_id,
                action="approval_decision",
                principal=principal,
                decision="deny",
                detail={"reason": "definition_digest_mismatch"},
            )
            raise ActiveTestAuthorizationError(
                "Test definition changed after submission; fresh approval is required"
            )
        dual_control = os.environ.get(
            "NITO_ACTIVE_TESTING_REQUIRE_DUAL_CONTROL", ""
        ).strip().lower() in {"1", "true", "yes", "on"}
        if dual_control and principal == test.created_by:
            self._audit(
                test_id=test.test_id,
                action="approval_decision",
                principal=principal,
                decision="deny",
                detail={"reason": "dual_control_required"},
            )
            raise ActiveTestAuthorizationError(
                "Dual control requires a different approver than the requester"
            )
        approved_at = now_utc()
        expires_at = approved_at + timedelta(hours=24)
        approval_id = str(uuid4())
        note = request.note if request else ""
        self.store.add_approval(
            approval_id=approval_id,
            test_id=test.test_id,
            plan_digest=test.plan_digest,
            principal=principal,
            decision="approved",
            note=note,
            created_at=approved_at,
        )
        updated = self._transition(
            test,
            "approved",
            principal=principal,
            action="approved",
            fields={
                "approved_by": principal,
                "approved_at": approved_at,
                "approval_expires_at": expires_at,
                "stop_reason": None,
            },
            detail={
                "approval_id": approval_id,
                "plan_digest": test.plan_digest,
                "expires_at": expires_at.isoformat(),
            },
        )
        self._audit(
            test_id=test.test_id,
            action="authorization_decision",
            principal=principal,
            decision="allow",
            detail={
                "reason": "explicit_operator_approval",
                "approval_id": approval_id,
                "plan_digest": test.plan_digest,
            },
        )
        return updated

    def reject_test(
        self,
        test_id: str,
        principal: str,
        request: ActiveTestApprovalRequest | None = None,
    ) -> ActiveTest:
        test = self.get_test(test_id)
        if test.status != "pending_approval":
            raise ActiveTestStateError("Only pending_approval active tests can be rejected")
        rejected_at = now_utc()
        note = request.note if request else ""
        approval_id = str(uuid4())
        self.store.add_approval(
            approval_id=approval_id,
            test_id=test.test_id,
            plan_digest=test.plan_digest,
            principal=principal,
            decision="rejected",
            note=note,
            created_at=rejected_at,
        )
        return self._transition(
            test,
            "cancelled",
            principal=principal,
            action="rejected",
            fields={
                "rejected_by": principal,
                "rejected_at": rejected_at,
                "cancelled_by": principal,
                "cancelled_at": rejected_at,
                "stop_reason": "rejected by operator",
            },
            detail={"approval_id": approval_id, "note": note},
        )

    def cancel_test(
        self,
        test_id: str,
        principal: str,
        request: ActiveTestCancelRequest | None = None,
    ) -> ActiveTest:
        test = self.get_test(test_id)
        if test.status not in {"draft", "pending_approval", "approved", "running", "blocked"}:
            raise ActiveTestStateError("Active test cannot be cancelled from its current status")
        cancelled_at = now_utc()
        reason = request.reason if request else "cancelled by operator"
        return self._transition(
            test,
            "cancelled",
            principal=principal,
            action="cancelled",
            fields={
                "cancelled_by": principal,
                "cancelled_at": cancelled_at,
                "stop_reason": reason,
            },
            detail={"reason": reason},
        )

    def assert_execution_allowed(self, test: ActiveTest, principal: str) -> None:
        """Fail closed unless explicit approval is present and still valid."""
        if test.status != "approved":
            self._audit(
                test_id=test.test_id,
                action="authorization_decision",
                principal=principal,
                decision="deny",
                detail={"reason": "explicit_approval_required", "status": test.status},
            )
            raise ActiveTestAuthorizationError(
                "Active test execution requires explicit operator approval"
            )
        approval = self.store.latest_approval(test.test_id)
        if (
            approval is None
            or approval.decision != "approved"
            or approval.plan_digest != test.plan_digest
            or compute_plan_digest(test.definition_payload()) != test.plan_digest
        ):
            self._audit(
                test_id=test.test_id,
                action="authorization_decision",
                principal=principal,
                decision="deny",
                detail={"reason": "approval_binding_invalid"},
            )
            raise ActiveTestAuthorizationError(
                "Active test approval is missing or no longer matches the definition"
            )
        if test.approval_expires_at is not None and test.approval_expires_at <= now_utc():
            self._audit(
                test_id=test.test_id,
                action="authorization_decision",
                principal=principal,
                decision="deny",
                detail={"reason": "approval_expired"},
            )
            raise ActiveTestAuthorizationError("Active test approval has expired")

    def run_test(self, test_id: str, principal: str):
        test = self.get_test(test_id)
        self._policy_check(test, principal, phase="execution")
        self.assert_execution_allowed(test, principal)
        raise ActiveTestStateError(
            "Active test execution is not available in this stage"
        )

    def engage_emergency_stop(self, principal: str) -> dict:
        self.policy.engage_emergency_stop(principal)
        return {"emergency_stop": True}

    def clear_emergency_stop(self, principal: str) -> dict:
        self.policy.clear_emergency_stop(principal)
        return {"emergency_stop": False}

    def emergency_stop_status(self) -> dict:
        return {"emergency_stop": self.policy.emergency_stop_active()}

    def get_proposal(self, test_id: str) -> ActiveTestProposal:
        test = self.get_test(test_id)
        approval = self.store.latest_approval(test.test_id)
        restrictions = {
            "allowed_methods": [test.method],
            "max_requests": test.request_limit,
            "timeout_seconds": test.timeout_seconds,
            "max_response_bytes": test.max_response_bytes,
            "redirects_followed": False,
            "no_state_change": True,
            "approved_parameter": test.parameter,
            "plan_digest": test.plan_digest,
            "definition_version": test.definition_version,
        }
        return ActiveTestProposal(
            test=test,
            restrictions=restrictions,
            approval_required=True,
            approved=(
                test.status in {"approved", "running", "completed"}
                and approval is not None
                and approval.decision == "approved"
                and approval.plan_digest == test.plan_digest
            ),
        )

    def list_results(self, test_id: str) -> dict:
        test = self.get_test(test_id)
        return {
            "test_id": test.test_id,
            "status": test.status,
            "runs": self.store.list_runs(test.test_id),
            "requests": self.store.list_requests(test.test_id),
        }

    def list_audit(self, test_id: str | None = None, limit: int = 200) -> list[ActiveTestAudit]:
        if test_id:
            self.get_test(test_id)
        return self.store.list_audit(test_id=test_id, limit=limit)


active_testing_engine = ActiveTestEngine()
