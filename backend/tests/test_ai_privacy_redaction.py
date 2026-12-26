import json

from app.ai.privacy import redact_sensitive_text


def test_redacts_secret_variants_and_operator_approval_key():
    payload = (
        "api_key=api-value secret=secret-value passwd=passwd-value "
        "NITO_APPROVAL_KEY=operator-value"
    )

    redacted = redact_sensitive_text(payload)

    for value in ("api-value", "secret-value", "passwd-value", "operator-value"):
        assert value not in redacted
    assert redacted.count("[REDACTED]") == 4


def test_redacts_json_secret_values_with_escaped_quotes_and_spaces():
    secret = 'prefix "quoted" suffix'
    payload = json.dumps({"secret": secret})

    redacted = redact_sensitive_text(payload)

    assert secret not in redacted
    assert "prefix" not in redacted
    assert "suffix" not in redacted
    assert "[REDACTED]" in redacted
