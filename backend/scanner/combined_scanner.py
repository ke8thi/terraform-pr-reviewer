
from backend.scanner.terraform_scanner import scan_terraform
from backend.scanner.checkov_scanner import run_checkov
from backend.scanner.terraform_validator import validate_terraform
from backend.scanner.terraform_plan import generate_terraform_plan
from backend.policies.policy_engine import check_company_policies
from backend.scanner.finding_deduplicator import deduplicate_findings
from backend.scanner.risk_scorer import score_findings


def run_all_scans(directory: str):

    print(f"Starting infrastructure review: {directory}")

    # -----------------------------------------
    # 1. Run individual scanners
    # -----------------------------------------

    custom_findings = scan_terraform(directory)
    checkov_findings = run_checkov(directory)
    policy_findings = check_company_policies(directory)

    terraform_validation = validate_terraform(directory)
    terraform_plan = generate_terraform_plan(directory)

    # -----------------------------------------
    # 2. Identify the source of each finding
    # -----------------------------------------

    tagged_custom = [
        {**finding, "source": "Custom Scanner"}
        for finding in custom_findings
    ]

    tagged_checkov = [
        {**finding, "source": "Checkov"}
        for finding in checkov_findings
    ]

    tagged_policy = [
        {**finding, "source": "Company Policy"}
        for finding in policy_findings
    ]

    # -----------------------------------------
    # 3. Combine raw findings
    # -----------------------------------------

    raw_findings = (
        tagged_custom
        + tagged_checkov
        + tagged_policy
    )

    # -----------------------------------------
    # 4. Deduplicate findings
    # -----------------------------------------

    consolidated_findings = deduplicate_findings(
        raw_findings
    )

    # -----------------------------------------
    # 5. Calculate risk scores
    # -----------------------------------------

    consolidated_findings = score_findings(
        consolidated_findings
    )

    # -----------------------------------------
    # 6. Calculate severity distribution
    # -----------------------------------------

    critical = sum(
        finding["severity"].upper() == "CRITICAL"
        for finding in consolidated_findings
    )

    high = sum(
        finding["severity"].upper() == "HIGH"
        for finding in consolidated_findings
    )

    medium = sum(
        finding["severity"].upper() == "MEDIUM"
        for finding in consolidated_findings
    )

    low = sum(
        finding["severity"].upper() == "LOW"
        for finding in consolidated_findings
    )

    # -----------------------------------------
    # 7. Calculate risk distribution
    # -----------------------------------------

    critical_risk = sum(
        finding["risk_level"] == "CRITICAL"
        for finding in consolidated_findings
    )

    high_risk = sum(
        finding["risk_level"] == "HIGH"
        for finding in consolidated_findings
    )

    medium_risk = sum(
        finding["risk_level"] == "MEDIUM"
        for finding in consolidated_findings
    )

    low_risk = sum(
        finding["risk_level"] == "LOW"
        for finding in consolidated_findings
    )

    # -----------------------------------------
    # 8. Rank findings by risk score
    # -----------------------------------------

    consolidated_findings.sort(
        key=lambda finding: finding["risk_score"],
        reverse=True
    )

    # -----------------------------------------
    # 9. Generate final review report
    # -----------------------------------------

    summary = {

        "project": directory,

        # Raw and consolidated statistics
        "raw_total_findings": len(raw_findings),

        "total_findings": len(consolidated_findings),

        "deduplicated_count": (
            len(raw_findings) - len(consolidated_findings)
        ),

        # Individual scanner statistics
        "custom_findings": len(custom_findings),

        "checkov_findings": len(checkov_findings),

        "policy_findings": len(policy_findings),

        # Severity distribution
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,

        # Risk distribution
        "critical_risk": critical_risk,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk,

        # Infrastructure analysis
        "terraform_validation": terraform_validation,
        "terraform_plan": terraform_plan,

        # Risk-ranked consolidated findings
        "findings": consolidated_findings,

        # Original findings for audit and debugging
        "raw_findings": raw_findings,

        # Company policy evidence
        "company_policy_findings": policy_findings

    }

    print(
        f"Raw findings: {len(raw_findings)} | "
        f"Unique findings: {len(consolidated_findings)}"
    )

    print(
        f"Risk distribution: "
        f"Critical={critical_risk}, "
        f"High={high_risk}, "
        f"Medium={medium_risk}, "
        f"Low={low_risk}"
    )

    return summary
