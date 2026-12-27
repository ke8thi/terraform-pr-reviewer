import json
import sys
from pathlib import Path


def generate_markdown(report):
    summary = report.get("summary", {})
    findings = report.get("findings", [])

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

    severity = summary.get("severity", {})
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if severity.get(level, 0):
            lines.append(f"- **{level}:** {severity[level]}")

    lines.extend(["", "### Security Findings", ""])

    if not findings:
        lines.append("No findings detected in the scanned Terraform directories.")
    else:
        for index, finding in enumerate(findings[:10], start=1):
            severity = str(finding.get("severity", "INFO")).upper()
            risk = finding.get("risk_level", "Not scored")
            title = finding.get("title", "Untitled finding")
            resource = finding.get("resource", "Not specified")
            file_name = finding.get("file", "Not specified")
            recommendation = finding.get("recommendation", "Review this finding.")

            lines.extend([
                f"#### {index}. [{severity}] {title}",
                f"- **Risk:** {risk}",
                f"- **Resource:** `{resource}`",
                f"- **File:** `{file_name}`",
                f"- **Recommendation:** {recommendation}",
                "",
            ])

        if len(findings) > 10:
            lines.append(
                f"_Showing 10 of {len(findings)} findings. "
                "See the workflow artifact for the complete report._"
            )

    lines.extend([
        "",
        "---",
        "_Generated automatically by Terraform PR Reviewer. "
        "This is static analysis; human review is required before merging._",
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
