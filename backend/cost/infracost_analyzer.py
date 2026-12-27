import json
import subprocess
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
HOME_ROOT = Path.home().resolve()


def _number(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def run_infracost_scan(terraform_directory):
    """
    Analyze a Terraform directory using the installed Infracost CLI.

    For safety, only directories inside the user's home directory
    or this application directory are accepted.
    """

    if not terraform_directory:
        raise ValueError("Please provide a Terraform project directory.")

    directory = Path(terraform_directory).expanduser().resolve()

    if not directory.is_dir():
        raise ValueError(f"Terraform directory does not exist: {directory}")

    allowed_roots = [HOME_ROOT, PROJECT_ROOT]

    if not any(
        directory.is_relative_to(root) and directory != root
        for root in allowed_roots
    ):
        raise ValueError(
            "For safety, choose a Terraform directory inside your home "
            "directory or this application directory."
        )

    terraform_files = list(directory.glob("*.tf"))

    if not terraform_files:
        raise ValueError(
            "No Terraform .tf files were found directly inside this directory."
        )

    try:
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
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("Infracost scan exceeded 180 seconds.") from exc

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        message = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(
            f"Infracost did not return valid JSON. {message}"
        ) from exc

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Infracost scan failed."
        )

    return analyze_infracost_data(data)


def analyze_infracost_data(data):
    """
    Convert the actual Infracost scan JSON into a dashboard-friendly report.
    """

    summary = data.get("summary", {})
    projects = data.get("projects", [])

    resources = []
    finops_findings = []
    tagging_findings = []

    for project in projects:

        project_name = project.get("project_name", "Unknown project")

        for resource in project.get("resources", []):

            components = []

            # Some costs are attached directly to a resource.
            all_components = list(resource.get("cost_components", []))

            # Other costs are attached to resource subresources.
            for subresource in resource.get("subresources", []):
                all_components.extend(
                    subresource.get("cost_components", [])
                )

            resource_cost = 0.0

            for component in all_components:
                cost = _number(
                    component.get("total_monthly_cost", 0)
                )

                resource_cost += cost

                components.append({
                    "name": component.get("name", "Unnamed component"),
                    "unit": component.get("unit", ""),
                    "price": component.get("price", ""),
                    "quantity": component.get("quantity", ""),
                    "monthly_cost": round(cost, 4),
                    "usage_based": component.get("usage_based", False)
                })

            resources.append({
                "project": project_name,
                "name": resource.get("name", "Unknown resource"),
                "type": resource.get("type", "Unknown"),
                "is_free": resource.get("is_free", False),
                "is_supported": resource.get("is_supported", False),
                "monthly_cost": round(resource_cost, 4),
                "cost_components": components
            })

        for finding in project.get("finops_results", []):

            failing_resources = finding.get("failing_resources", [])

            if failing_resources:
                finops_findings.append({
                    "project": project_name,
                    "policy_id": finding.get("policy_id"),
                    "policy_name": finding.get("policy_name"),
                    "message": finding.get("policy_message"),
                    "resources": [
                        item.get("name", item.get("address", "Unknown"))
                        for item in failing_resources
                    ]
                })

        for finding in project.get("tagging_results", []):

            failing_resources = finding.get("failing_resources", [])

            if failing_resources:
                tagging_findings.append({
                    "project": project_name,
                    "policy_id": finding.get("policy_id"),
                    "policy_name": finding.get("policy_name"),
                    "message": finding.get("message"),
                    "resources": [
                        {
                            "address": item.get("address"),
                            "resource_type": item.get("resource_type"),
                            "missing_tags": item.get(
                                "missing_mandatory_tags", []
                            ),
                            "invalid_tags": item.get("invalid_tags", []),
                            "propagation_problems": item.get(
                                "propagation_problems", []
                            ),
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
            "project_count": summary.get("projects", len(projects)),
            "total_monthly_cost": _number(
                summary.get("total_monthly_cost", 0)
            ),
            "resource_count": summary.get("resources", len(resources)),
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
        "project_details": data.get("projects", []),
        "estimate_note": (
            "Estimates depend on resource configuration and usage assumptions. "
            "A zero estimate does not guarantee zero real-world cost. "
            "Review unsupported resources and usage-based components."
        )
    }
