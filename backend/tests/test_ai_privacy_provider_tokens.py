"""Regression tests for cloud-bound provider credential redaction."""


def test_redaction_covers_additional_secret_fields_and_provider_tokens():
    from app.ai.privacy import redact_sensitive_text

    # Build synthetic token-like values at runtime so repository files do not
    # contain complete secret-scanner patterns.
    synthetic = {
        "aws": "AKIA" + "1234567890ABCDEF",
        "gcp": "AIza" + "123456789abcdefghijklmnopqrstuvwxyz",
        "ghp": "ghp_" + "abcdefghijklmnopqrstuvwxyz" + "1234567890",
        "gh_pat": "github_pat_" + "abcdefghijklmnopqrstuvwxyz" + "1234567890",
        "slack": "xoxb-" + "1234567890" + "-abcdefghij",
        "gitlab": "glpat-" + "abcdefghijklmnopqrstuvwxyz" + "1234567890",
        "npm": "npm_" + "abcdefghijklmnopqrstuvwxyz" + "1234567890",
        "pypi": "pypi-" + "abcdefghijklmnopqrstuvwxyz" + "1234567890",
        "google_oauth": "ya29." + "abcdefghijklmnopqrstuvwxyz" + "1234567890",
        "aws_temp": "ASIA" + "1234567890ABCDEF",
        "private_key": "-----BEGIN " + "RSA PRIVATE KEY-----\nFAKE-PRIVATE-KEY-MATERIAL\n-----END RSA PRIVATE KEY-----",
    }
    value = (
        "authorization: Bearer header.secret.value "
        "authorization: Basic dXNlcjpwYXNzd29yZA== "
        "https://api-user:api-password@internal.example/path "
        'client_secret="oauth-secret" '
        "secret=generic-secret "
        "private_key=private-value "
        + " ".join(synthetic.values())
    )
    result = redact_sensitive_text(value)

    for secret in (
        "header.secret.value",
        "dXNlcjpwYXNzd29yZA==",
        "api-user:api-password",
        "oauth-secret",
        "generic-secret",
        "private-value",
        "FAKE-PRIVATE-KEY-MATERIAL",
        *synthetic.values(),
    ):
        assert secret not in result


def test_redaction_preserves_non_secret_context():
    from app.ai.privacy import redact_sensitive_text

    value = 'The token count=120 and the service is healthy.'
    assert redact_sensitive_text(value) == value
