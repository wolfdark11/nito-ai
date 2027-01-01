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
from app.active_testing.executor import (
    ActiveTestBudgetExceeded,
    ActiveTestCancelled,
    ActiveTestExecutionError,
    ControlledHttpExecutor,
)
from app.active_testing.modules import ModuleInput, evaluate as evaluate_module, list_modules
from app.active_testing.policy import (
    ActiveTestingPolicyGate,
    PolicyDeniedError,
    max_concurrent_runs,
)
from app.active_testing.store import ActiveTestStore, active_test_store
from app.models.investigation import EvidenceCreate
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
        executor: ControlledHttpExecutor | None = None,
    ) -> None:
        self.store = store or active_test_store
        self.memory = memory or investigation_memory
        self.policy = policy or ActiveTestingPolicyGate(store=self.store)
        self.executor = executor or ControlledHttpExecutor(
            store=self.store, memory=self.memory, policy=self.policy
        )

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

    def propose_from_orchestrator(
        self,
        data: ActiveTestCreate,
        principal: str,
        *,
        submit_for_approval: bool = False,
    ) -> ActiveTest:
        """Create an orchestrator proposal without approving or running it.

        The result is always `draft` by default, or `pending_approval` only
        when explicitly requested. This method has no code path to approve,
        reject, cancel, or execute a test.
        """
        test = self.create_test(data.session_id, data, principal)
        if submit_for_approval:
            test = self.submit_for_approval(test.test_id, principal)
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

    def _run_snapshot(self, test_id: str, run_id: str) -> dict:
        test = self.get_test(test_id)
        run = self.store.get_run(run_id)
        requests = self.store.list_requests(test.test_id)
        return {
            "test_id": test.test_id,
            "run_id": run_id,
            "status": test.status,
            "run_status": run.status if run else None,
            "stop_reason": test.stop_reason,
            "request_count": test.request_count,
            "requests": requests,
            "results": [
                {
                    "request_id": item.request_id,
                    "observation_id": item.observation_id,
                    "detection_status": item.detection_status,
                    "confidence": item.confidence,
                    "verification_status": item.verification_status,
                    "validation_status": item.module_details.get("validation_status", "unverified"),
                    "module_details": item.module_details,
                }
                for item in requests
            ],
            "observation_ids": [item.observation_id for item in requests if item.observation_id],
        }

    def _finalize_run(
        self,
        *,
        test_id: str,
        run_id: str,
        status: str,
        reason: str | None,
        principal: str,
        request_count: int,
        action: str,
    ) -> None:
        completed_at = now_utc()
        self.store.update_run(
            run_id,
            {
                "status": status,
                "completed_at": completed_at,
                "stop_reason": reason,
                "request_count": request_count,
            },
        )
        fresh = self.get_test(test_id)
        if fresh.status == "running":
            self._transition(
                fresh,
                status,
                principal=principal,
                action=action,
                fields={
                    "stop_reason": reason,
                    "last_error": reason if status in {"failed", "blocked"} else None,
                    "request_count": request_count,
                },
                detail={"run_id": run_id, "stop_reason": reason},
            )
        elif fresh.status == status or fresh.status == "cancelled":
            self._audit(
                test_id=test_id,
                action=action,
                principal=principal,
                decision="allow",
                detail={"run_id": run_id, "stop_reason": reason, "status": fresh.status},
            )

    def run_test(self, test_id: str, principal: str):
        test = self.get_test(test_id)
        try:
            self._policy_check(test, principal, phase="execution")
            self.assert_execution_allowed(test, principal)
        except Exception:
            raise
        started_at = now_utc()
        run_id = str(uuid4())
        try:
            self.store.claim_run(
                run_id=run_id,
                test_id=test.test_id,
                principal=principal,
                max_concurrent=max_concurrent_runs(),
                started_at=started_at,
            )
        except ValueError as exc:
            reason = str(exc)
            self._audit(
                test_id=test.test_id,
                action="authorization_decision",
                principal=principal,
                decision="deny",
                detail={"phase": "run_start", "reason": reason},
            )
            if reason == "explicit_approval_required":
                raise ActiveTestAuthorizationError(reason) from exc
            raise ActiveTestStateError(reason) from exc
        self._audit(
            test_id=test.test_id,
            action="authorization_decision",
            principal=principal,
            decision="allow",
            detail={
                "phase": "run_start",
                "reason": "approved_test_started",
                "run_id": run_id,
                "plan_digest": test.plan_digest,
            },
        )
        self._audit(
            test_id=test.test_id,
            action="run_started",
            principal=principal,
            decision="allow",
            detail={"run_id": run_id},
        )
        try:
            outcomes = self.executor.execute(test, run_id, principal)
        except ActiveTestCancelled as exc:
            count = len(self.store.list_requests(test.test_id))
            self._finalize_run(
                test_id=test.test_id,
                run_id=run_id,
                status="cancelled",
                reason=str(exc),
                principal=principal,
                request_count=count,
                action="run_cancelled",
            )
            return self._run_snapshot(test.test_id, run_id)
        except ActiveTestBudgetExceeded as exc:
            count = len(self.store.list_requests(test.test_id))
            self._finalize_run(
                test_id=test.test_id,
                run_id=run_id,
                status="blocked",
                reason=str(exc),
                principal=principal,
                request_count=count,
                action="run_blocked",
            )
            return self._run_snapshot(test.test_id, run_id)
        except (ActiveTestExecutionError, PolicyDeniedError) as exc:
            reason = getattr(exc, "reason", str(exc))
            count = len(self.store.list_requests(test.test_id))
            self._finalize_run(
                test_id=test.test_id,
                run_id=run_id,
                status="blocked",
                reason=reason,
                principal=principal,
                request_count=count,
                action="run_blocked",
            )
            return self._run_snapshot(test.test_id, run_id)
        except Exception as exc:
            count = len(self.store.list_requests(test.test_id))
            self._finalize_run(
                test_id=test.test_id,
                run_id=run_id,
                status="failed",
                reason=f"execution_failed:{type(exc).__name__}",
                principal=principal,
                request_count=count,
                action="run_failed",
            )
            return self._run_snapshot(test.test_id, run_id)
        count = len(outcomes)
        for outcome in outcomes:
            record = outcome["request"]
            module_result = evaluate_module(
                test.category,
                ModuleInput(
                    target_url=record.target_url,
                    method=record.method,
                    status_code=record.status_code,
                    headers=record.response_headers,
                    excerpt=record.response_excerpt,
                    outcome=record.outcome,
                ),
            )
            self.store.update_request_result(
                record.request_id,
                detection_status=module_result.detection_status,
                confidence=module_result.confidence,
                verification_status=module_result.verification_status,
                module_details=module_result.model_dump(),
            )
            self._integrate_validation(
                test=test,
                run_id=run_id,
                record=record,
                module_result=module_result,
                principal=principal,
            )
        if any(item["scope_blocked"] for item in outcomes):
            self._finalize_run(
                test_id=test.test_id,
                run_id=run_id,
                status="blocked",
                reason="redirect_out_of_scope",
                principal=principal,
                request_count=count,
                action="run_blocked",
            )
            self._audit(
                test_id=test.test_id,
                action="scope_violation",
                principal=principal,
                decision="deny",
                detail={"run_id": run_id, "reason": "redirect_out_of_scope"},
            )
            return self._run_snapshot(test.test_id, run_id)
        self._finalize_run(
            test_id=test.test_id,
            run_id=run_id,
            status="completed",
            reason=None,
            principal=principal,
            request_count=count,
            action="run_completed",
        )
        return self._run_snapshot(test.test_id, run_id)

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

    def _integrate_validation(
        self,
        *,
        test: ActiveTest,
        run_id: str,
        record,
        module_result,
        principal: str,
    ) -> None:
        if not record.observation_id:
            return
        if module_result.validation_status == "verified":
            verdict = "passed"
            stance = "supports"
        elif module_result.detection_status == "not_detected":
            verdict = "failed"
            stance = "contradicts"
        else:
            verdict = "inconclusive"
            stance = "context"
        digest = hashlib.sha256(
            f"{run_id}|{record.request_id}|{module_result.module_id}|"
            f"{module_result.detection_status}|{module_result.verification_status}".encode(
                "utf-8"
            )
        ).hexdigest()
        self.memory.record_verification(
            test.hypothesis_id,
            verifier="active-testing-verifier",
            verdict=verdict,
            method="independent_active_module_verifier",
            checked_observation_ids=[record.observation_id],
            evidence_digest=digest,
            summary=module_result.summary[:500],
        )
        self.memory.add_evidence(
            test.hypothesis_id,
            EvidenceCreate(
                observation_id=record.observation_id,
                kind="http_response",
                stance=stance,
                provenance="observed",
                summary=(module_result.summary or "Active module validation result")[:500],
                content={
                    "source": "active_testing_validation",
                    "test_id": test.test_id,
                    "run_id": run_id,
                    "request_id": record.request_id,
                    "plan_digest": test.plan_digest,
                    "module_id": module_result.module_id,
                    "detection_status": module_result.detection_status,
                    "confidence": module_result.confidence,
                    "verification_status": module_result.verification_status,
                    "validation_status": module_result.validation_status,
                    "details": module_result.details,
                },
            ),
            recorded_by=principal,
        )

    def retest_test(self, test_id: str, principal: str) -> ActiveTest:
        original = self.get_test(test_id)
        data = ActiveTestCreate.model_validate(
            {
                **original.definition_payload(),
                "session_id": original.session_id,
            }
        )
        retest = self._build_test(
            session_id=original.session_id,
            data=data,
            principal=principal,
            parent_test_id=original.test_id,
        )
        self._policy_check(retest, principal, phase="retest_create")
        self.store.insert_test(retest)
        self._audit(
            test_id=retest.test_id,
            action="retest_created",
            principal=principal,
            decision="allow",
            detail={
                "parent_test_id": original.test_id,
                "plan_digest": retest.plan_digest,
                "status": retest.status,
            },
        )
        return retest

    def list_results(self, test_id: str) -> dict:
        test = self.get_test(test_id)
        return {
            "test_id": test.test_id,
            "status": test.status,
            "runs": self.store.list_runs(test.test_id),
            "requests": self.store.list_requests(test.test_id),
        }

    def get_overview(self, session_id: str | None = None) -> dict:
        return {
            "stats": self.store.overview_stats(session_id),
            "tests": self.list_tests(session_id=session_id, limit=50),
            "scope_violations": self.store.list_scope_violations(session_id),
            "emergency_stop": self.policy.emergency_stop_active(),
            "modules": list_modules(),
        }

    def audit_ai_advisory(
        self,
        test_id: str,
        principal: str,
        *,
        advisory_type: str,
        status: str,
        provider: str | None = None,
        model: str | None = None,
    ) -> None:
        """Record an advisory request; this never modifies test state."""
        self._audit(
            test_id=test_id,
            action="ai_advisory_requested",
            principal=principal,
            decision="allow",
            detail={
                "advisory_type": advisory_type,
                "status": status,
                "provider": provider,
                "model": model,
                "state_changed": False,
            },
        )

    def list_audit(self, test_id: str | None = None, limit: int = 200) -> list[ActiveTestAudit]:
        if test_id:
            self.get_test(test_id)
        return self.store.list_audit(test_id=test_id, limit=limit)


active_testing_engine = ActiveTestEngine()
