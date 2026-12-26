from app.core.error_sanitizer import (
    MAX_ERROR_MESSAGE_LENGTH,
    sanitize_error_message,
)


def test_error_sanitizer_redacts_authorization_and_bearer_tokens():
    result = sanitize_error_message(
        "request failed Authorization: Bearer abc.def.ghi"
    )

    assert "abc.def.ghi" not in result
    assert "[REDACTED]" in result


def test_error_sanitizer_redacts_common_secret_assignments():
    result = sanitize_error_message(
        "executor failed api_key=secret-value password: 'another-secret'"
    )

    assert "secret-value" not in result
    assert "another-secret" not in result
    assert result.count("[REDACTED]") == 2


def test_error_sanitizer_bounds_message_length():
    result = sanitize_error_message("x" * (MAX_ERROR_MESSAGE_LENGTH + 100))

    assert len(result) == MAX_ERROR_MESSAGE_LENGTH
    assert result.endswith("...")
