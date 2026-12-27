from backend.ai import finding_explainer


SAMPLE_FINDING = {
    "severity": "HIGH",
    "title": "Public SSH access detected",
    "file": "main.tf",
    "resource": "aws_security_group.web",
    "recommendation": "Restrict SSH access to trusted IP addresses."
}


def test_explains_finding_successfully(monkeypatch):
    monkeypatch.setattr(
        finding_explainer,
        "generate_ai_response",
        lambda prompt: "This security group allows public SSH access."
    )

    result = finding_explainer.explain_finding(SAMPLE_FINDING)

    assert result["success"] is True
    assert result["finding"] == "Public SSH access detected"
    assert result["severity"] == "HIGH"
    assert result["verified"] is False
    assert result["review_required"] is True
    assert "public SSH access" in result["ai_explanation"]


def test_handles_ollama_error(monkeypatch):
    monkeypatch.setattr(
        finding_explainer,
        "generate_ai_response",
        lambda prompt: "ERROR: Cannot connect to Ollama."
    )

    result = finding_explainer.explain_finding(SAMPLE_FINDING)

    assert result["success"] is False
    assert result["verified"] is False
    assert result["review_required"] is True
    assert "ERROR:" in result["ai_explanation"]


def test_uses_fallback_values_for_missing_fields(monkeypatch):
    captured = {}

    def fake_generate(prompt):
        captured["prompt"] = prompt
        return "Insufficient information to explain this finding."

    monkeypatch.setattr(
        finding_explainer,
        "generate_ai_response",
        fake_generate
    )

    result = finding_explainer.explain_finding({})

    assert result["success"] is True
    assert result["finding"] == "Unknown finding"
    assert result["severity"] == "UNKNOWN"
    assert result["file"] == "Unknown file"
    assert "No recommendation provided." in captured["prompt"]



def test_prompt_contains_security_instructions(monkeypatch):
    captured = {}

    def fake_generate(prompt):
        captured["prompt"] = prompt
        return "Security explanation."

    monkeypatch.setattr(
        finding_explainer,
        "generate_ai_response",
        fake_generate
    )

    finding_explainer.explain_finding(SAMPLE_FINDING)

    prompt = captured["prompt"]

    assert "SECURITY RISK" in prompt
    assert "POTENTIAL IMPACT" in prompt
    assert "RECOMMENDED ACTION" in prompt
    assert "NEVER write Terraform or HCL" in prompt
    assert "NEVER write code blocks" in prompt
    assert "NEVER invent bucket names, VPC IDs, IP addresses or ports" in prompt
    assert "NEVER claim that a fix was applied or verified" in prompt
    assert "Return only the three requested sections" in prompt
