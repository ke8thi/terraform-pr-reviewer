
import re


UNSAFE_PATTERNS = [
    r"```(?:hcl|terraform)",
    r"\bresource\s+\"[^\"]+\"\s+\"[^\"]+\"\s*\{",
    r"\bterraform\s+apply\b",
    r"\bterraform\s+destroy\b",
]

FALSE_VERIFICATION_PATTERNS = [
    r"\bfix has been applied\b",
    r"\bfix was applied\b",
    r"\bsuccessfully applied the fix\b",
    r"\bfix has been verified\b",
    r"\bverified successfully\b",
]

UNSUPPORTED_CLAIM_PATTERNS = [
    r"\bdata breaches?\b",
    r"\bcredential theft\b",
    r"\bsteal(?:ing)? credentials\b",
    r"\bdenial.of.service\b",
    r"\bddos attacks?\b",
    r"\bunauthorized users? (?:can|could|might|may) access\b",
    r"\battack(?:er|ers)? (?:has|have) accessed\b",
    r"\bcompromised\b",
]


def validate_ai_response(
    response: str,
    allowed_urls: list[str] | None = None
) -> dict:
    """
    Basic pattern-based AI safety filter.

    This does not establish factual accuracy.
    Human review remains mandatory.
    """

    if not response or not response.strip():
        return {
            "valid": False,
            "reason": "AI returned an empty explanation."
        }

    for pattern in UNSAFE_PATTERNS:
        if re.search(pattern, response, re.IGNORECASE):
            return {
                "valid": False,
                "reason": "AI response contains Terraform code or execution instructions."
            }

    for pattern in FALSE_VERIFICATION_PATTERNS:
        if re.search(pattern, response, re.IGNORECASE):
            return {
                "valid": False,
                "reason": "AI response makes an unsupported fix-verification claim."
            }

    urls = re.findall(r"https?://[^\s)]+", response)

    allowed_urls = allowed_urls or []

    for url in urls:
        if url.rstrip(".,") not in allowed_urls:
            return {
                "valid": False,
                "reason": "AI response contains an unapproved external URL."
            }

    for pattern in UNSUPPORTED_CLAIM_PATTERNS:
        if re.search(pattern, response, re.IGNORECASE):
            return {
                "valid": False,
                "reason": "AI response contains potentially unsupported security claims."
            }

    return {
        "valid": True,
        "reason": "Basic AI response safety checks passed. Human factual review is still required."
    }
