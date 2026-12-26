import hmac
import os

from fastapi import Header, HTTPException


MIN_APPROVAL_KEY_BYTES = 32


def require_approval_principal(
    x_nito_approval_key: str | None = Header(default=None),
) -> str:
    """Authenticate the operator allowed to approve orchestration plans."""
    expected_key = os.getenv("NITO_APPROVAL_KEY")
    principal = os.getenv("NITO_APPROVAL_PRINCIPAL")

    if (
        not expected_key
        or len(expected_key.encode("utf-8")) < MIN_APPROVAL_KEY_BYTES
        or not principal
        or not principal.strip()
    ):
        raise HTTPException(
            status_code=503,
            detail=(
                "Operator authentication is not securely configured; "
                "the approval key must contain at least 32 UTF-8 bytes "
                "and the principal must be non-empty"
            ),
        )

    if not x_nito_approval_key or not hmac.compare_digest(
        x_nito_approval_key, expected_key
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid operator credentials",
        )

    return principal
