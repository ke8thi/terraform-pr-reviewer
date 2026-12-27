import re
from pathlib import Path

from backend.scanner.terraform_resource_utils import (
    extract_terraform_resources
)


def extract_nested_blocks(content, block_name):
    """Extract contents of nested Terraform blocks by name."""
    blocks = []

    pattern = re.compile(
        rf'\b{re.escape(block_name)}\s*\{{'
    )

    for match in pattern.finditer(content):
        opening_brace = content.find("{", match.start())
        depth = 0

        for index in range(opening_brace, len(content)):
            if content[index] == "{":
                depth += 1
            elif content[index] == "}":
                depth -= 1

                if depth == 0:
                    blocks.append(
                        content[opening_brace + 1:index]
                    )
                    break

    return blocks


def has_public_ingress(resource):
    """Check whether a resource permits unrestricted inbound access."""

    resource_type = resource["resource_type"]
    resource_content = resource["content"]

    # Inline ingress blocks inside aws_security_group.
    ingress_blocks = extract_nested_blocks(
        resource_content, "ingress"
    )

    for block in ingress_blocks:
        if re.search(r'0\.0\.0\.0/0', block):
            return True

    # Standalone aws_security_group_rule resources.
    if resource_type == "aws_security_group_rule":
        rule_type = re.search(
            r'\btype\s*=\s*"([^"]+)"',
            resource_content
        )

        if rule_type and rule_type.group(1) == "ingress":
            if re.search(r'0\.0\.0\.0/0', resource_content):
                return True

    # Standalone modern AWS ingress rule resources.
    if resource_type == "aws_vpc_security_group_ingress_rule":
        if re.search(r'\bcidr_ipv4\s*=\s*"0\.0\.0\.0/0"',
                     resource_content):
            return True

    return False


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
        resources = extract_terraform_resources(file_path)

        for resource in resources:
            resource_content = resource["content"]

            # Check unrestricted inbound access only.
            if has_public_ingress(resource):
                findings.append({
                    "severity": "HIGH",
                    "title": "Public network access detected",
                    "file": str(file_path),
                    "resource": resource["resource"],
                    "recommendation": (
                        "Restrict inbound access to trusted IP ranges."
                    )
                })

            # Check hardcoded secrets.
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

            # Check unencrypted storage.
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
