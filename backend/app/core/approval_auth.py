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
        or not expected_key.isascii()
        or len(expected_key.encode("ascii")) < MIN_APPROVAL_KEY_BYTES
        or not principal
        or not principal.strip()
    ):
        raise HTTPException(
            status_code=503,
            detail=(
                "Operator authentication is not securely configured; "
                "the approval key must contain at least 32 ASCII bytes "
                "and the principal must be non-empty"
            ),
        )

    supplied_key = x_nito_approval_key
    if (
        supplied_key is None
        or not supplied_key.isascii()
        or not hmac.compare_digest(
            supplied_key.encode("ascii"),
            expected_key.encode("ascii"),
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid operator credentials",
        )

    return principal
