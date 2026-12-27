"""Regression tests for cloud-bound provider credential redaction."""


def test_redaction_covers_additional_secret_fields_and_provider_tokens():
    from app.ai.privacy import redact_sensitive_text

    value = (
        'authorization: Bearer header.secret.value '
        'authorization: Basic dXNlcjpwYXNzd29yZA== '
        'https://api-user:api-password@internal.example/path '
        'client_secret="oauth-secret" '
        'secret=generic-secret '
        'private_key=private-value '
        'AKIA1234567890ABCDEF '
        'AIza123456789abcdefghijklmnopqrstuvwxyz '
        'ghp_abcdefghijklmnopqrstuvwxyz1234567890 '
        'github_pat_abcdefghijklmnopqrstuvwxyz1234567890 '
        'xoxb-1234567890-abcdefghij '
        'glpat-abcdefghijklmnopqrstuvwxyz1234567890 '
        'npm_abcdefghijklmnopqrstuvwxyz1234567890 '
        'pypi-abcdefghijklmnopqrstuvwxyz1234567890 '
        'ya29.abcdefghijklmnopqrstuvwxyz1234567890 '
        'ASIA1234567890ABCDEF '
        '-----BEGIN RSA PRIVATE KEY-----\nFAKE-PRIVATE-KEY-MATERIAL\n-----END RSA PRIVATE KEY-----'
    )
    result = redact_sensitive_text(value)

    for secret in (
        "header.secret.value",
        "dXNlcjpwYXNzd29yZA==",
        "api-user:api-password",
        "oauth-secret",
        "generic-secret",
        "private-value",
        "AKIA1234567890ABCDEF",
        "AIza123456789abcdefghijklmnopqrstuvwxyz",
        "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
        "github_pat_abcdefghijklmnopqrstuvwxyz1234567890",
        "xoxb-1234567890-abcdefghij",
        "glpat-abcdefghijklmnopqrstuvwxyz1234567890",
        "npm_abcdefghijklmnopqrstuvwxyz1234567890",
        "pypi-abcdefghijklmnopqrstuvwxyz1234567890",
        "ya29.abcdefghijklmnopqrstuvwxyz1234567890",
        "ASIA1234567890ABCDEF",
        "FAKE-PRIVATE-KEY-MATERIAL",
    ):
        assert secret not in result


def test_redaction_preserves_non_secret_context():
    from app.ai.privacy import redact_sensitive_text

    value = 'The token count=120 and the service is healthy.'
    assert redact_sensitive_text(value) == value
