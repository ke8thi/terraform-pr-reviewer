
import re
from pathlib import Path

from backend.scanner.terraform_resource_utils import (
    extract_terraform_resources
)


def scan_terraform(directory: str):
    findings = []

    terraform_files = list(Path(directory).rglob("*.tf"))

    if not terraform_files:
        return [{
            "severity": "INFO",
            "title": "No Terraform files found",
            "file": directory,
            "recommendation": "Add .tf files to the project."
        }]

    for file_path in terraform_files:

        content = file_path.read_text(errors="ignore")

        resources = extract_terraform_resources(file_path)

        # Check public network access inside each resource
        for resource in resources:

            resource_content = resource["content"]

            if re.search(
                r'0\.0\.0\.0/0',
                resource_content
            ):
                findings.append({
                    "severity": "HIGH",
                    "title": "Public network access detected",
                    "file": str(file_path),
                    "resource": resource["resource"],
                    "recommendation": (
                        "Restrict access to trusted IP ranges."
                    )
                })

            # Check hardcoded secrets
            if re.search(
                r'(password|secret|access_key)\s*=\s*"[^"]+"',
                resource_content,
                re.IGNORECASE
            ):
                findings.append({
                    "severity": "CRITICAL",
                    "title": "Possible hardcoded secret",
                    "file": str(file_path),
                    "resource": resource["resource"],
                    "recommendation": (
                        "Use environment variables or a secrets manager."
                    )
                })

            # Check unencrypted storage
            if re.search(
                r'encrypted\s*=\s*false',
                resource_content,
                re.IGNORECASE
            ):
                findings.append({
                    "severity": "HIGH",
                    "title": "Storage encryption disabled",
                    "file": str(file_path),
                    "resource": resource["resource"],
                    "recommendation": "Enable encryption for storage."
                })

    return findings
