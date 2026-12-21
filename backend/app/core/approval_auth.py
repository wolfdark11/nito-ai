import hmac
import os

from fastapi import Header, HTTPException


MIN_APPROVAL_KEY_BYTES = 32


def operator_auth_is_configured() -> bool:
    """Return whether the operator authentication environment is valid."""
    expected_key = os.getenv("NITO_APPROVAL_KEY")
    principal = os.getenv("NITO_APPROVAL_PRINCIPAL")
    return bool(
        expected_key
        and expected_key.isascii()
        and len(expected_key.encode("ascii")) >= MIN_APPROVAL_KEY_BYTES
        and principal
        and principal.strip()
    )


def require_approval_principal(
    x_nito_approval_key: str | None = Header(default=None),
) -> str:
    """Authenticate the operator allowed to approve orchestration plans."""
    if not operator_auth_is_configured():
        raise HTTPException(
            status_code=503,
            detail=(
                "Operator authentication is not securely configured; "
                "the approval key must contain at least 32 ASCII bytes "
                "and the principal must be non-empty"
            ),
        )

    expected_key = os.getenv("NITO_APPROVAL_KEY")
    principal = os.getenv("NITO_APPROVAL_PRINCIPAL")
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
