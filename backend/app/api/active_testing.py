from fastapi import APIRouter, Depends, HTTPException, Query

from app.active_testing.advisory import draft_rationale, interpret_results
from app.active_testing.models import (
    ActiveTest,
    ActiveTestAdvisoryRequest,
    ActiveTestAdvisoryResponse,
    ActiveTestApprovalRequest,
    ActiveTestAudit,
    ActiveTestCancelRequest,
    ActiveTestCreate,
    ActiveTestProposal,
    ActiveTestUpdate,
)
from app.active_testing.service import (
    ActiveTestAuthorizationError,
    ActiveTestEngine,
    ActiveTestNotFoundError,
    ActiveTestStateError,
    active_testing_engine,
)
from app.core.approval_auth import require_approval_principal
from app.active_testing.modules import list_modules
from app.core.error_sanitizer import sanitize_error_message

router = APIRouter(prefix="/active-tests", tags=["Active Testing"])


def _not_found(exc: Exception) -> HTTPException:
    return HTTPException(status_code=404, detail=sanitize_error_message(exc))


def _bad_request(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=sanitize_error_message(exc))


def _forbidden(exc: Exception) -> HTTPException:
    return HTTPException(status_code=403, detail=sanitize_error_message(exc))


@router.post("", response_model=ActiveTest, status_code=201)
def create_active_test(
    data: ActiveTestCreate,
    principal: str = Depends(require_approval_principal),
):
    """Create a draft active test proposal. No request is sent."""
    try:
        return active_testing_engine.create_test(data.session_id, data, principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestAuthorizationError as exc:
        raise _forbidden(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.get("", response_model=list[ActiveTest])
def list_active_tests(
    session_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    principal: str = Depends(require_approval_principal),
):
    return active_testing_engine.list_tests(
        session_id=session_id, status=status, category=category, limit=limit
    )


@router.post("/emergency-stop")
def engage_emergency_stop(principal: str = Depends(require_approval_principal)):
    """Immediately block all future active test dispatch."""
    return active_testing_engine.engage_emergency_stop(principal)


@router.delete("/emergency-stop")
def clear_emergency_stop(principal: str = Depends(require_approval_principal)):
    return active_testing_engine.clear_emergency_stop(principal)


@router.get("/emergency-stop/status")
def emergency_stop_status(principal: str = Depends(require_approval_principal)):
    return active_testing_engine.emergency_stop_status()


@router.get("/overview")
def active_testing_overview(
    session_id: str | None = Query(default=None),
    principal: str = Depends(require_approval_principal),
):
    """Dashboard overview: stats, tests, scope alerts and emergency stop state."""
    return active_testing_engine.get_overview(session_id)


@router.get("/modules")
def list_active_test_modules(principal: str = Depends(require_approval_principal)):
    """List the conservative initial validation modules and their limits."""
    return list_modules()


@router.get("/{test_id}", response_model=ActiveTest)
def get_active_test(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.get_test(test_id)
    except LookupError as exc:
        raise _not_found(exc) from exc


@router.patch("/{test_id}", response_model=ActiveTest)
def update_active_test(
    test_id: str,
    data: ActiveTestUpdate,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.update_test(test_id, data, principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestAuthorizationError as exc:
        raise _forbidden(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.post("/{test_id}/submit", response_model=ActiveTest)
def submit_active_test(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.submit_for_approval(test_id, principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.post("/{test_id}/approve", response_model=ActiveTest)
def approve_active_test(
    test_id: str,
    data: ActiveTestApprovalRequest | None = None,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.approve_test(test_id, principal, data)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestAuthorizationError as exc:
        raise _forbidden(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.post("/{test_id}/reject", response_model=ActiveTest)
def reject_active_test(
    test_id: str,
    data: ActiveTestApprovalRequest | None = None,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.reject_test(test_id, principal, data)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.post("/{test_id}/cancel", response_model=ActiveTest)
def cancel_active_test(
    test_id: str,
    data: ActiveTestCancelRequest | None = None,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.cancel_test(test_id, principal, data)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.post("/{test_id}/run")
def run_active_test(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.run_test(test_id, principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestAuthorizationError as exc:
        raise _forbidden(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.post("/{test_id}/retest", response_model=ActiveTest, status_code=201)
def retest_active_test(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Create a fresh draft test linked to historical results; needs new approval."""
    try:
        return active_testing_engine.retest_test(test_id, principal)
    except LookupError as exc:
        raise _not_found(exc) from exc
    except ActiveTestAuthorizationError as exc:
        raise _forbidden(exc) from exc
    except ActiveTestStateError as exc:
        raise _bad_request(exc) from exc


@router.get("/{test_id}/proposal", response_model=ActiveTestProposal)
def get_active_test_proposal(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    """Return the operator review view with limits and restrictions."""
    try:
        return active_testing_engine.get_proposal(test_id)
    except LookupError as exc:
        raise _not_found(exc) from exc


@router.post(
    "/{test_id}/ai/rationale", response_model=ActiveTestAdvisoryResponse
)
async def active_test_ai_rationale(
    test_id: str,
    data: ActiveTestAdvisoryRequest | None = None,
    principal: str = Depends(require_approval_principal),
):
    """Return advisory rationale text only; never changes test state."""
    try:
        test = active_testing_engine.get_test(test_id)
    except LookupError as exc:
        raise _not_found(exc) from exc
    result = await draft_rationale(
        test, allow_cloud=data.allow_cloud if data else False
    )
    active_testing_engine.audit_ai_advisory(
        test_id,
        principal,
        advisory_type=result.advisory_type,
        status=result.status,
        provider=result.provider,
        model=result.model,
    )
    return result


@router.post(
    "/{test_id}/ai/interpret", response_model=ActiveTestAdvisoryResponse
)
async def active_test_ai_interpret(
    test_id: str,
    data: ActiveTestAdvisoryRequest | None = None,
    principal: str = Depends(require_approval_principal),
):
    """Return advisory interpretation of stored results; never changes state."""
    try:
        test = active_testing_engine.get_test(test_id)
    except LookupError as exc:
        raise _not_found(exc) from exc
    records = active_testing_engine.store.list_requests(test.test_id)
    result = await interpret_results(
        test, records, allow_cloud=data.allow_cloud if data else False
    )
    active_testing_engine.audit_ai_advisory(
        test_id,
        principal,
        advisory_type=result.advisory_type,
        status=result.status,
        provider=result.provider,
        model=result.model,
    )
    return result


@router.get("/{test_id}/results")
def get_active_test_results(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.list_results(test_id)
    except LookupError as exc:
        raise _not_found(exc) from exc


@router.get("/{test_id}/audit", response_model=list[ActiveTestAudit])
def get_active_test_audit(
    test_id: str,
    principal: str = Depends(require_approval_principal),
):
    try:
        return active_testing_engine.list_audit(test_id=test_id)
    except LookupError as exc:
        raise _not_found(exc) from exc
