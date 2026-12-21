import hmac
import os

from fastapi import Header, HTTPException


def require_approval_principal(
    x_nito_approval_key: str | None = Header(default=None),
) -> str:
    """Authenticate the operator allowed to approve orchestration plans."""
    expected_key = os.getenv("NITO_APPROVAL_KEY")
    principal = os.getenv("NITO_APPROVAL_PRINCIPAL")

    if not expected_key or not principal:
        raise HTTPException(
            status_code=503,
            detail="Plan approval is not configured on this server",
        )

    if not x_nito_approval_key or not hmac.compare_digest(
        x_nito_approval_key, expected_key
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid plan approval credentials",
        )

    return principal
