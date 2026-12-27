import json
import subprocess


def run_checkov(directory: str):
    command = [
        "checkov",
        "-d", directory,
        "--framework", "terraform",
        "-o", "json"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=180
    )

    if not result.stdout.strip():
        return [{
            "severity": "ERROR",
            "title": "Checkov produced no JSON output",
            "file": directory,
            "recommendation": result.stderr[:1000]
        }]

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [{
            "severity": "ERROR",
            "title": "Unable to parse Checkov report",
            "file": directory,
            "recommendation": result.stdout[:1000]
        }]

    # Support both dictionary and list response formats
    if isinstance(report, dict):
        framework_results = [report]
    elif isinstance(report, list):
        framework_results = report
    else:
        return []

    findings = []

    for framework_result in framework_results:

        if not isinstance(framework_result, dict):
            continue

        results = framework_result.get("results", {})

        if not isinstance(results, dict):
            continue

        failed_checks = results.get("failed_checks", [])

        for check in failed_checks:

            if not isinstance(check, dict):
                continue

            findings.append({
                "severity": (
                    check.get("severity") or "MEDIUM"
                ).upper(),

                "title": check.get(
                    "check_name",
                    "Security issue"
                ),

                "check_id": check.get("check_id"),

                "file": check.get("file_path"),

                "resource": check.get("resource"),

                "recommendation": check.get("guideline")
                    or "Review this Terraform security configuration."
            })

    return findings
