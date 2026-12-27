from backend.ai.ollama_client import generate_ai_response


def explain_finding(finding: dict) -> dict:
    """
    Explain one Terraform security finding using local AI.
    """

    severity = finding.get("severity", "UNKNOWN")
    title = finding.get("title") or finding.get("check_name", "Unknown finding")
    file_name = finding.get("file") or finding.get("file_path", "Unknown file")
    recommendation = finding.get("recommendation", "No recommendation provided.")
    resource = finding.get("resource", "Not specified")
    prompt = f"""
You are reviewing a Terraform security finding.

Use only the information provided below.

Finding: {title}
Severity: {severity}
File: {file_name}
Resource: {resource}
Existing scanner recommendation: {recommendation}

Explain the finding using these sections:

1. SECURITY RISK
Explain the actual security exposure in 2 short sentences.
Do not exaggerate or claim authentication is disabled.

2. IMPACT
Explain what could happen if the issue is not fixed.

3. RECOMMENDED FIX
Explain the smallest appropriate configuration change.

4. TERRAFORM FIX
Only provide a Terraform snippet if the necessary resource
configuration is known from the supplied information.

For public SSH access:
- The relevant configuration is an aws_security_group ingress rule.
- Restrict TCP port 22 to a trusted CIDR.
- Use "YOUR_TRUSTED_PUBLIC_IP/32" as a placeholder.
- Do not invent VPC IDs, AMI IDs, resource names or other resources.
- Do not output an aws_instance block.
- Do not change unrelated configuration.

If insufficient information is available, explicitly say so.
Never claim that the suggested fix has been tested.
Never run terraform apply.

Keep the response concise.
"""
    ai_response = generate_ai_response(prompt)

    if ai_response.startswith("ERROR:"):
        return {
            "success": False,
            "finding": title,
            "ai_explanation": ai_response,
            "verified": False,
            "review_required": True
        }

    return {
        "success": True,
        "finding": title,
        "severity": severity,
        "file": file_name,
        "ai_explanation": ai_response,
        "verified": False,
        "review_required": True,
        "model": "qwen2.5:1.5b"
    }
