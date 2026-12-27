
import json
import subprocess
from pathlib import Path


def generate_terraform_plan(directory: str):
    directory = str(Path(directory).resolve())
    terraform_files = list(Path(directory).rglob("*.tf"))

    for file_path in terraform_files:
        content = file_path.read_text(errors="ignore")

        if 'provider "aws"' in content:
            return {
                "success": False,
                "skipped": True,
                "error": "Plan skipped: AWS credentials are not configured."
            }

    try:
        result = subprocess.run(
            [
                "terraform",
                "plan",
                "-refresh=false",
                "-input=false",
                "-no-color",
                "-out=tfplan"
            ],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=300
        )

        if result.returncode != 0:
            return {
                "success": False,
                "error": result.stderr.strip() or result.stdout.strip()
            }

        json_result = subprocess.run(
            ["terraform", "show", "-json", "tfplan"],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=120
        )

        if json_result.returncode != 0:
            return {
                "success": False,
                "error": json_result.stderr.strip()
            }

        plan_data = json.loads(json_result.stdout)

        changes = []

        for resource in plan_data.get("resource_changes", []):
            change = resource.get("change", {})

            changes.append({
                "address": resource.get("address"),
                "type": resource.get("type"),
                "actions": change.get("actions", [])
            })

        return {
            "success": True,
            "total_changes": len(changes),
            "changes": changes
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "error": "Terraform plan timed out."
        }

    except FileNotFoundError:
        return {
            "success": False,
            "error": "Terraform CLI was not found."
        }

    except json.JSONDecodeError:
        return {
            "success": False,
            "error": "Unable to parse Terraform plan JSON."
        }
