
import json
import subprocess
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def run_infracost_scan(terraform_directory):
    """
    Run Infracost against a Terraform project
    and return its structured JSON output.
    """

    directory = Path(terraform_directory).resolve()

    allowed_root = (PROJECT_ROOT / "terraform_samples").resolve()

    if not directory.is_relative_to(allowed_root):
        raise ValueError("Terraform directory is outside the allowed samples folder")

    if not directory.is_dir():
        raise ValueError("Terraform directory does not exist")

    result = subprocess.run(
        [
            "infracost",
            "scan",
            str(directory),
            "--json"
        ],
        capture_output=True,
        text=True,
        timeout=180
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Infracost scan failed: {result.stderr.strip()}"
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Infracost returned invalid JSON") from exc

    return analyze_infracost_data(data)


def analyze_infracost_data(data):
    """
    Convert Infracost JSON into a dashboard-friendly report.
    """

    summary = data.get("summary", {})
    projects = data.get("projects", [])

    resources = []
    finops_findings = []
    tagging_findings = []

    for project in projects:

        for resource in project.get("resources", []):

            resource_cost = 0.0
            components = []

            for subresource in resource.get("subresources", []):

                for component in subresource.get("cost_components", []):

                    cost = float(
                        component.get("total_monthly_cost", 0) or 0
                    )

                    resource_cost += cost

                    components.append({
                        "name": component.get("name"),
                        "unit": component.get("unit"),
                        "price": component.get("price"),
                        "quantity": component.get("quantity"),
                        "monthly_cost": cost,
                        "usage_based": component.get("usage_based", False)
                    })

            resources.append({
                "name": resource.get("name"),
                "type": resource.get("type"),
                "is_free": resource.get("is_free", False),
                "is_supported": resource.get("is_supported", False),
                "monthly_cost": round(resource_cost, 4),
                "cost_components": components
            })

        for finding in project.get("finops_results", []):

            failing_resources = finding.get("failing_resources", [])

            if failing_resources:
                finops_findings.append({
                    "policy_id": finding.get("policy_id"),
                    "policy_name": finding.get("policy_name"),
                    "message": finding.get("policy_message"),
                    "resources": [
                        item.get("name") for item in failing_resources
                    ]
                })

        for finding in project.get("tagging_results", []):

            failing_resources = finding.get("failing_resources", [])

            if failing_resources:
                tagging_findings.append({
                    "policy_id": finding.get("policy_id"),
                    "policy_name": finding.get("policy_name"),
                    "message": finding.get("message"),
                    "resources": [
                        {
                            "address": item.get("address"),
                            "resource_type": item.get("resource_type"),
                            "missing_tags": item.get("missing_mandatory_tags", []),
                            "invalid_tags": item.get("invalid_tags", []),
                            "propagation_problems": item.get("propagation_problems", []),
                            "file": item.get("path"),
                            "line": item.get("line")
                        }
                        for item in failing_resources
                    ]
                })

    return {
        "status": "success",
        "currency": data.get("currency", "USD"),
        "summary": {
            "total_monthly_cost": float(
                summary.get("total_monthly_cost", 0) or 0
            ),
            "resource_count": summary.get("resources", 0),
            "costed_resources": summary.get("costed_resources", 0),
            "free_resources": summary.get("free_resources", 0),
            "finops_policy_count": summary.get("finops_policies", 0),
            "failing_finops_policies": summary.get(
                "failing_finops_policies", 0
            ),
            "tagging_policy_count": summary.get("tagging_policies", 0),
            "failing_tagging_policies": summary.get(
                "failing_tagging_policies", 0
            )
        },
        "resources": resources,
        "finops_findings": finops_findings,
        "tagging_findings": tagging_findings,
        "estimate_note": (
            "Cost estimates depend on configured usage assumptions. "
            "A zero estimate does not guarantee zero real-world cost."
        )
    }
