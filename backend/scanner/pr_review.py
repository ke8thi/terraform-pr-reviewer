import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from backend.scanner.terraform_scanner import scan_terraform
from backend.scanner.checkov_scanner import run_checkov
from backend.policies.policy_engine import check_company_policies
from backend.scanner.finding_deduplicator import deduplicate_findings
from backend.scanner.risk_scorer import score_findings


def get_changed_directories(base_sha, root):
    result = subprocess.run(
        [
            "git", "diff", "--name-only", "--diff-filter=ACMRT",
            f"{base_sha}...HEAD", "--", "*.tf", "*.tfvars"
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=True
    )

    changed_files = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    ]

    directories = set()

    for filename in changed_files:
        file_path = (root / filename).resolve()

        if not file_path.is_relative_to(root.resolve()):
            continue

        if file_path.parent.exists():
            directories.add(file_path.parent)

    # Avoid scanning a nested directory twice.
    selected = []

    for directory in sorted(directories, key=lambda p: len(p.parts)):
        if not any(directory.is_relative_to(parent) for parent in selected):
            selected.append(directory)

    return changed_files, selected


def run_pr_review(directories):
    raw_findings = []

    scanners = [
        ("Custom Scanner", scan_terraform),
        ("Checkov", run_checkov),
        ("Company Policy", check_company_policies),
    ]

    for directory in directories:
        print(f"Reviewing Terraform directory: {directory}")

        for source, scanner in scanners:
            try:
                findings = scanner(str(directory))

                for finding in findings:
                    raw_findings.append({
                        **finding,
                        "source": source
                    })

            except Exception as error:
                raw_findings.append({
                    "severity": "ERROR",
                    "title": f"{source} execution failed",
                    "file": str(directory),
                    "source": source,
                    "recommendation": str(error)[:1000]
                })

    consolidated = deduplicate_findings(raw_findings)
    scored = score_findings(consolidated)

    severity_counts = Counter(
        str(item.get("severity", "INFO")).upper()
        for item in scored
    )

    risk_counts = Counter(
        str(item.get("risk_level", "LOW")).upper()
        for item in scored
    )

    return {
        "summary": {
            "directories_scanned": len(directories),
            "raw_findings": len(raw_findings),
            "total_findings": len(scored),
            "duplicates_removed": len(raw_findings) - len(scored),
            "severity": dict(severity_counts),
            "risk": dict(risk_counts),
        },
        "findings": scored
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-ref")
    parser.add_argument("--directory", default=".")
    parser.add_argument("--output", default="pr-review-report.json")
    parser.add_argument("--fail-on", choices=["none", "high", "critical"],
                        default="high")
    args = parser.parse_args()

    root = Path.cwd().resolve()

    if args.base_ref:
        changed_files, directories = get_changed_directories(
            args.base_ref, root
        )
    else:
        changed_files = []
        target = (root / args.directory).resolve()

        if not target.is_relative_to(root):
            raise ValueError("Scan directory must be inside the repository.")

        if not target.is_dir():
            raise ValueError("Scan directory does not exist.")

        directories = [target]

    report = run_pr_review(directories)

    report["changed_files"] = changed_files
    report["review_type"] = (
        "pull_request_changes" if args.base_ref else "local_directory"
    )

    output_path = (root / args.output).resolve()

    if not output_path.is_relative_to(root):
        raise ValueError("Report output must be inside the repository.")

    output_path.write_text(json.dumps(report, indent=2, default=str))

    summary = report["summary"]

    print("\n===== TERRAFORM PR REVIEW =====")
    print(json.dumps(summary, indent=2))
    print(f"\nReport saved: {output_path}")

    fail_levels = {
        "none": [],
        "high": ["HIGH", "CRITICAL"],
        "critical": ["CRITICAL"]
    }

    blocking = fail_levels[args.fail_on]

    has_blocking_finding = any(
        str(item.get("severity", "")).upper() in blocking
        for item in report["findings"]
    )

    if has_blocking_finding:
        print("\nREVIEW STATUS: ACTION REQUIRED")
        sys.exit(1)

    print("\nREVIEW STATUS: PASSED")


if __name__ == "__main__":
    main()
