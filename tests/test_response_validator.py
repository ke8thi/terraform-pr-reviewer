
from backend.ai.response_validator import validate_ai_response


def test_accepts_safe_explanation():
    response = """
    SECURITY RISK:
    Public network access was detected.

    POTENTIAL IMPACT:
    Unauthorized access may be possible.

    RECOMMENDED ACTION:
    Restrict inbound access to trusted IP ranges.
    """

    result = validate_ai_response(response)
    assert result["valid"] is True


def test_rejects_terraform_code():
    response = """
    ```hcl
    resource "aws_security_group" "example" {
        name = "example"
    }
    ```
    """

    result = validate_ai_response(response)
    assert result["valid"] is False


def test_rejects_terraform_execution_command():
    result = validate_ai_response(
        "Run terraform apply to fix the issue."
    )
    assert result["valid"] is False


def test_rejects_false_fix_verification():
    result = validate_ai_response(
        "The fix has been verified successfully."
    )
    assert result["valid"] is False


def test_rejects_empty_response():
    assert validate_ai_response("")["valid"] is False


def test_rejects_whitespace_response():
    assert validate_ai_response("   ")["valid"] is False


def test_accepts_explanation_without_code():
    response = (
        "The finding indicates a potential security risk. "
        "Restrict inbound access to trusted IP ranges."
    )
    assert validate_ai_response(response)["valid"] is True


def test_rejects_unsupported_data_breach_claim():
    response = "This configuration has caused data breaches."
    assert validate_ai_response(response)["valid"] is False


def test_rejects_unsupported_credential_theft_claim():
    response = "This configuration could result in credential theft."
    assert validate_ai_response(response)["valid"] is False


def test_rejects_unapproved_external_url():
    response = (
        "Read the recommendation at "
        "https://example.com/security"
    )
    assert validate_ai_response(response)["valid"] is False


def test_accepts_explicitly_allowed_url():
    url = "https://example.com/security"
    response = f"Read the recommendation at {url}"

    result = validate_ai_response(
        response,
        allowed_urls=[url]
    )
    assert result["valid"] is True

def test_rejects_unsupported_ddos_claim():
    response = "This could expose the system to DDoS attacks."

    result = validate_ai_response(response)

    assert result["valid"] is False