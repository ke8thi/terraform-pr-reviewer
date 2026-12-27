
import json
import sys
from pathlib import Path

from backend.ai.deterministic_explainer import (
    explain_finding_deterministically
)


def generate_markdown(report):
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    ai_explanations = report.get("ai_explanations", {})
    fix_previews = report.get("fix_previews", {})
    cost_analysis = report.get("cost_analysis")

    blocking = any(
        str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL"}
        for item in findings
    )

    status = "ACTION REQUIRED" if blocking else "PASSED"
    status_icon = "🔴" if blocking else "🟢"

    lines = [
        "<!-- terraform-pr-review -->",
        "# Terraform PR Security Review",
        "",
        f"## {status_icon} Review Status: {status}",
        "",
        "### Summary",
        "",
        f"- Directories scanned: **{summary.get('directories_scanned', 0)}**",
        f"- Total findings: **{summary.get('total_findings', 0)}**",
        f"- Raw findings: **{summary.get('raw_findings', 0)}**",
        f"- Duplicates removed: **{summary.get('duplicates_removed', 0)}**",
        "",
        "### Severity Breakdown",
        "",
    ]

    severity_summary = summary.get("severity", {})

    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if severity_summary.get(level, 0):
            lines.append(
                f"- **{level}:** {severity_summary[level]}"
            )

    lines.extend(["", "### Security Findings", ""])

    if not findings:
        lines.append(
            "No findings detected in the scanned Terraform directories."
        )

    for index, finding in enumerate(findings[:10], start=1):
        severity = str(finding.get("severity", "INFO")).upper()
        risk = finding.get("risk_level", "Not scored")
        title = finding.get("title", "Untitled finding")
        resource = finding.get("resource", "Not specified")
        file_name = finding.get("file", "Not specified")
        recommendation = finding.get(
            "recommendation", "Review this finding."
        )

        lines.extend([
            f"#### {index}. [{severity}] {title}",
            f"- **Risk:** {risk}",
            f"- **Resource:** `{resource}`",
            f"- **File:** `{file_name}`",
            f"- **Scanner Recommendation:** {recommendation}",
            "",
        ])

        # Deterministic, evidence-grounded explanation
        explanation = explain_finding_deterministically(finding)

        lines.extend([
            "**Security Risk Explanation**",
            "",
            explanation["security_risk"],
            "",
            "**Potential Impact**",
            "",
            explanation["potential_impact"],
            "",
            "**Recommended Action**",
            "",
            explanation["recommended_action"],
            "",
            f"- **Evidence Sources:** "
            f"{', '.join(explanation.get('evidence_sources', [])) or 'Not available'}",
            f"- **Evidence Count:** {explanation.get('evidence_count', 0)}",
            "- **Explanation Type:** Deterministic",
            "- **Human Review:** Required",
            "",
        ])

        # Optional local AI explanation
        ai_data = ai_explanations.get(str(index), {})

        if ai_data.get("ai_explanation"):
            lines.extend([
                "**Supplementary AI Explanation**",
                "",
                ai_data["ai_explanation"],
                "",
                "_AI-generated supplementary explanation. "
                "Human factual review is required. "
                "It is not proof that a fix is secure._",
                "",
            ])

        # Proposed Terraform fix preview
        fix_data = fix_previews.get(str(index), {})

        if fix_data.get("proposed_content"):
            lines.extend([
                "**Proposed Terraform Fix Preview**",
                "",
                "```hcl",
                fix_data["proposed_content"],
                "```",
                "",
                "_Preview only. Original Terraform files are not modified._",
                "",
            ])

    if len(findings) > 10:
        lines.append(
            f"_Showing 10 of {len(findings)} findings. "
            "See the workflow artifact for the complete report._"
        )

    # Cost analysis
    lines.extend(["", "### Cost Analysis", ""])

    if not cost_analysis:
        lines.append(
            "Cost analysis was not included in this review."
        )

    elif cost_analysis.get("status") != "success":
        lines.append(
            "Cost analysis was unavailable or unsuccessful."
        )

    else:
        cost_summary = cost_analysis.get("summary", {})
        currency = cost_analysis.get("currency", "USD")
        monthly_cost = cost_summary.get("total_monthly_cost", 0)

        lines.extend([
            f"- **Estimated monthly cost:** {currency} {monthly_cost:,.2f}",
            f"- **Resources:** {cost_summary.get('resource_count', 0)}",
            f"- **Costed resources:** {cost_summary.get('costed_resources', 0)}",
            f"- **Free resources:** {cost_summary.get('free_resources', 0)}",
            f"- **Failing FinOps policies:** "
            f"{cost_summary.get('failing_finops_policies', 0)}",
            f"- **Failing tagging policies:** "
            f"{cost_summary.get('failing_tagging_policies', 0)}",
            "",
            cost_analysis.get(
                "estimate_note",
                "Cost estimates depend on usage assumptions."
            ),
        ])

        finops_findings = cost_analysis.get(
            "finops_findings", []
        )

        if finops_findings:
            lines.extend([
                "",
                "**FinOps Policy Findings**",
                ""
            ])

            for finding in finops_findings:
                lines.append(
                    f"- **{finding.get('policy_name', 'Policy')}**: "
                    f"{finding.get('message', 'Review required.')}"
                )

        tagging_findings = cost_analysis.get(
            "tagging_findings", []
        )

        if tagging_findings:
            lines.extend([
                "",
                "**Tagging Policy Findings**",
                ""
            ])

            for finding in tagging_findings:
                lines.append(
                    f"- **{finding.get('policy_name', 'Policy')}**: "
                    f"{finding.get('message', 'Review required.')}"
                )

    lines.extend([
        "",
        "---",
        "_Generated automatically by Terraform PR Reviewer. "
        "Static analysis is not a guarantee of security. "
        "Deterministic explanations are based on scanner findings. "
        "AI explanations and cost estimates require human review "
        "before merging or deploying._",
    ])

    return "\n".join(lines)


def main():
    if len(sys.argv) != 3:
        raise SystemExit(
            "Usage: python backend/reports/pr_markdown.py INPUT.json OUTPUT.md"
        )

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    report = json.loads(input_path.read_text())
    output_path.write_text(generate_markdown(report))

    print(f"Markdown review generated: {output_path}")


if __name__ == "__main__":
    main()
