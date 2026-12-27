
from backend.reports.pr_markdown import generate_markdown


SAMPLE_REPORT = {
    "summary": {
        "directories_scanned": 1,
        "total_findings": 1,
        "raw_findings": 2,
        "duplicates_removed": 1,
        "severity": {"HIGH": 1}
    },
    "findings": [
        {
            "severity": "HIGH",
            "risk_level": "HIGH",
            "title": "Public SSH access detected",
            "resource": "aws_security_group.web",
            "file": "main.tf",
            "recommendation": "Restrict SSH to trusted IP addresses."
        }
    ]
}


def test_generates_basic_security_report():
    result = generate_markdown(SAMPLE_REPORT)

    assert "Terraform PR Security Review" in result
    assert "ACTION REQUIRED" in result
    assert "Public SSH access detected" in result
    assert "HIGH" in result


def test_includes_ai_explanation():
    report = {
        **SAMPLE_REPORT,
        "ai_explanations": {
            "1": {
                "ai_explanation": "Public SSH access increases exposure."
            }
        }
    }

    result = generate_markdown(report)

    assert "AI Explanation" in result
    assert "Public SSH access increases exposure." in result
    assert "human review" in result


def test_includes_terraform_fix_preview():
    report = {
        **SAMPLE_REPORT,
        "fix_previews": {
            "1": {
                "proposed_content": (
                    'cidr_blocks = ["10.0.0.0/24"]'
                )
            }
        }
    }

    result = generate_markdown(report)

    assert "Proposed Terraform Fix Preview" in result
    assert 'cidr_blocks = ["10.0.0.0/24"]' in result
    assert "Preview only" in result


def test_includes_cost_analysis():
    report = {
        **SAMPLE_REPORT,
        "cost_analysis": {
            "status": "success",
            "currency": "USD",
            "summary": {
                "total_monthly_cost": 25.50,
                "resource_count": 3,
                "costed_resources": 2,
                "free_resources": 1,
                "failing_finops_policies": 1,
                "failing_tagging_policies": 0
            },
            "finops_findings": [
                {
                    "policy_name": "Cost Optimization",
                    "message": "Review oversized resources."
                }
            ],
            "tagging_findings": [],
            "estimate_note": "Usage assumptions affect estimates."
        }
    }

    result = generate_markdown(report)

    assert "Cost Analysis" in result
    assert "USD 25.50" in result
    assert "Cost Optimization" in result
    assert "Usage assumptions affect estimates." in result


def test_handles_missing_optional_data():
    result = generate_markdown(SAMPLE_REPORT)

    assert "AI Explanation" not in result
    assert "Proposed Terraform Fix Preview" not in result
    assert "Cost analysis was not included" in result


def test_handles_empty_security_findings():
    report = {
        "summary": {},
        "findings": []
    }

    result = generate_markdown(report)

    assert "Review Status: PASSED" in result
    assert "No findings detected" in result


def test_handles_failed_cost_analysis():
    report = {
        **SAMPLE_REPORT,
        "cost_analysis": {
            "status": "error"
        }
    }

    result = generate_markdown(report)

    assert "Cost analysis was unavailable" in result
