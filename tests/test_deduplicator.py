
from backend.scanner.finding_deduplicator import deduplicate_findings


def test_merges_duplicate_findings_from_multiple_scanners():
    findings = [
        {
            "severity": "HIGH",
            "title": "Public network access detected",
            "resource": "aws_security_group.demo",
            "source": "Custom Scanner"
        },
        {
            "severity": "HIGH",
            "title": "Public SSH access",
            "resource": "aws_security_group.demo",
            "source": "Company Policy"
        },
        {
            "severity": "MEDIUM",
            "title": "Security group is publicly accessible",
            "resource": "aws_security_group.demo",
            "source": "Checkov"
        }
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 1
    assert result[0]["occurrence_count"] == 3
    assert set(result[0]["sources"]) == {
        "Custom Scanner",
        "Company Policy",
        "Checkov"
    }


def test_preserves_highest_severity():
    findings = [
        {
            "severity": "MEDIUM",
            "title": "Public network access",
            "resource": "aws_security_group.demo",
            "source": "Checkov"
        },
        {
            "severity": "CRITICAL",
            "title": "Public network access",
            "resource": "aws_security_group.demo",
            "source": "Custom Scanner"
        }
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 1
    assert result[0]["severity"] == "CRITICAL"
    assert result[0]["highest_severity"] == "CRITICAL"


def test_keeps_different_resources_separate():
    findings = [
        {
            "severity": "HIGH",
            "title": "Public network access",
            "resource": "aws_security_group.sg_one"
        },
        {
            "severity": "HIGH",
            "title": "Public network access",
            "resource": "aws_security_group.sg_two"
        }
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 2
