
from backend.scanner.risk_scorer import calculate_risk


def test_high_public_network_finding():
    finding = {
        "severity": "HIGH",
        "title": "Public network access detected",
        "category": "PUBLIC_NETWORK_ACCESS",
        "resource": "aws_security_group.demo"
    }

    result = calculate_risk(finding)

    assert result["risk_score"] == 75
    assert result["risk_level"] == "HIGH"


def test_critical_sensitive_resource():
    finding = {
        "severity": "CRITICAL",
        "title": "Hardcoded secret detected",
        "category": "HARDCODED_SECRET",
        "resource": "aws_s3_bucket.database",
        "recommendation": "Remove exposed secret"
    }

    result = calculate_risk(finding)

    assert result["risk_score"] == 80
    assert result["risk_level"] == "CRITICAL"


def test_medium_severity_finding():
    finding = {
        "severity": "MEDIUM",
        "title": "Missing description",
        "category": "OTHER",
        "resource": "aws_security_group.demo"
    }

    result = calculate_risk(finding)

    assert result["risk_score"] == 25
    assert result["risk_level"] == "LOW"


def test_original_finding_is_not_modified():
    finding = {
        "severity": "HIGH",
        "title": "Public network access",
        "category": "PUBLIC_NETWORK_ACCESS",
        "resource": "aws_security_group.demo"
    }

    calculate_risk(finding)

    assert "risk_score" not in finding
    assert "risk_level" not in finding
