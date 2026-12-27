
import re
from pathlib import Path

from backend.scanner.terraform_resource_utils import (
    extract_terraform_resources
)


def check_company_policies(directory: str):
    findings = []

    terraform_files = list(Path(directory).rglob("*.tf"))

    for file_path in terraform_files:

        content = file_path.read_text(errors="ignore")

        resources = extract_terraform_resources(file_path)

        # Policy 1: Block public SSH access
        for resource in resources:

            if resource["resource_type"] == "aws_security_group":

                if re.search(
                    r'from_port\s*=\s*22[\s\S]*?'
                    r'to_port\s*=\s*22[\s\S]*?'
                    r'protocol\s*=\s*"tcp"[\s\S]*?'
                    r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"',
                    resource["content"]
                ):
                    findings.append({
                        "severity": "HIGH",
                        "policy": "COMPANY-001",
                        "title": "Public SSH/network access is prohibited",
                        "file": str(file_path),
                        "resource": resource["resource"],
                        "recommendation": (
                            "Restrict SSH access to approved IP ranges."
                        )
                    })

        # Policy 2: Require encryption for S3 buckets
        for resource in resources:

            if resource["resource_type"] == "aws_s3_bucket":
                encryption_exists = any(
                    item["resource_type"]
                    == "aws_s3_bucket_server_side_encryption_configuration"
                    and re.search(
                        rf'aws_s3_bucket\.{re.escape(resource["resource_name"])}\.id',
                        item["content"]
                    )
                    for item in resources
                )

                if not encryption_exists:
                    findings.append({
                        "severity": "HIGH",
                        "policy": "COMPANY-002",
                        "title": "S3 encryption configuration is missing",
                        "file": str(file_path),
                        "resource": resource["resource"],
                        "recommendation": (
                            "Configure server-side encryption for the S3 bucket."
                        )
                    })

        # Policy 3: Require mandatory tags
        for resource in resources:

            if resource["resource_type"] == "aws_instance":

                if not re.search(r'\btags\s*=', resource["content"]):

                    findings.append({
                        "severity": "MEDIUM",
                        "policy": "COMPANY-003",
                        "title": "Mandatory resource tags are missing",
                        "file": str(file_path),
                        "resource": resource["resource"],
                        "recommendation": (
                            "Add Owner, Environment and Project tags."
                        )
                    })

    return findings
