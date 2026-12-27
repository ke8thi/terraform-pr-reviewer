
import ipaddress
import re
import shutil
import tempfile

from pathlib import Path

from backend.scanner.terraform_scanner import scan_terraform
from backend.scanner.checkov_scanner import run_checkov
from backend.scanner.terraform_validator import validate_terraform


def replace_public_ssh_cidr(content: str, trusted_cidr: str):
    """
    Replace only the public CIDR in an SSH ingress rule.
    Returns updated content and number of replacements.
    """

    ingress_pattern = re.compile(
        r'(?P<block>ingress\s*\{[^{}]*\})',
        re.DOTALL
    )

    replacements = 0

    def update_ingress(match):
        nonlocal replacements

        block = match.group("block")

        from_port = re.search(r'from_port\s*=\s*22\b', block)
        to_port = re.search(r'to_port\s*=\s*22\b', block)
        protocol = re.search(r'protocol\s*=\s*"tcp"', block)

        if not (from_port and to_port and protocol):
            return block

        updated_block, count = re.subn(
            r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]',
            f'cidr_blocks = ["{trusted_cidr}"]',
            block
        )

        replacements += count
        return updated_block

    updated_content = ingress_pattern.sub(update_ingress, content)

    return updated_content, replacements

def preview_public_ssh_fix(
    directory: str,
    target_file: str,
    trusted_cidr: str
) -> dict:
    """
    Generate a preview of the targeted SSH remediation.
    Does not modify the original Terraform file.
    """

    source_dir = Path(directory).resolve()
    source_file = (source_dir / target_file).resolve()

    if not source_dir.is_dir():
        raise ValueError("Terraform project directory does not exist.")

    if not source_file.is_relative_to(source_dir):
        raise ValueError("Target file is outside the project directory.")

    if not source_file.is_file() or source_file.suffix != ".tf":
        raise ValueError("A valid Terraform file is required.")

    try:
        network = ipaddress.ip_network(trusted_cidr, strict=False)
    except ValueError:
        raise ValueError("Invalid trusted CIDR.")

    if network.prefixlen == 0:
        raise ValueError("A public all-addresses CIDR cannot be used.")

    original_content = source_file.read_text()

    updated_content, replacements = replace_public_ssh_cidr(
        original_content,
        str(network)
    )

    if replacements == 0:
        raise ValueError(
            "No public SSH ingress rule on TCP port 22 was found."
        )

    return {
        "success": True,
        "preview_only": True,
        "original_project_modified": False,
        "target_file": target_file,
        "replacement_cidr": str(network),
        "replacements": replacements,
        "changes": [
            {
                "type": "MODIFY",
                "resource": "SSH ingress rule",
                "before": 'cidr_blocks = ["0.0.0.0/0"]',
                "after": f'cidr_blocks = ["{network}"]'
            }
        ],
        "original_content": original_content,
        "proposed_content": updated_content,
        "message": "Remediation preview generated. No files were modified."
    }


def verify_public_ssh_fix(
    directory: str,
    target_file: str,
    trusted_cidr: str
) -> dict:

    source_dir = Path(directory).resolve()
    source_file = (source_dir / target_file).resolve()

    if not source_dir.is_dir():
        raise ValueError("Terraform project directory does not exist.")

    if not source_file.is_relative_to(source_dir):
        raise ValueError("Target file is outside the project directory.")

    if not source_file.is_file() or source_file.suffix != ".tf":
        raise ValueError("A valid Terraform file is required.")

    try:
        network = ipaddress.ip_network(trusted_cidr, strict=False)
    except ValueError:
        raise ValueError("Invalid trusted CIDR.")

    if network.prefixlen == 0:
        raise ValueError("A public all-addresses CIDR cannot be used.")

    original_content = source_file.read_text()

    updated_content, replacements = replace_public_ssh_cidr(
        original_content,
        str(network)
    )

    if replacements == 0:
        raise ValueError(
            "No public SSH ingress rule on TCP port 22 was found."
        )

    with tempfile.TemporaryDirectory(prefix="terraform-fix-") as temp:

        working_dir = Path(temp) / "project"

        shutil.copytree(source_dir, working_dir)

        relative_file = source_file.relative_to(source_dir)
        copied_file = working_dir / relative_file

        copied_file.write_text(updated_content)

        # 1. Custom scanner
        custom_findings = scan_terraform(str(working_dir))

        remaining_public = [
            finding for finding in custom_findings
            if finding.get("severity") == "HIGH"
            and "network access" in finding.get("title", "").lower()
        ]

        # 2. Checkov
        checkov_findings = run_checkov(str(working_dir))

        ssh_checkov_findings = [
            finding for finding in checkov_findings
            if "ssh" in finding.get("title", "").lower()
            or "ssh" in str(finding.get("check_id", "")).lower()
        ]

        # 3. Terraform validation
        terraform_results = validate_terraform(str(working_dir))

        custom_passed = len(remaining_public) == 0
        terraform_passed = terraform_results.get("success", False)

        # 4. Verify the exact SSH rule in the modified copy
        final_content = copied_file.read_text()

        exact_ssh_rule_passed = (
            f'cidr_blocks = ["{network}"]' in final_content
            and not (
                re.search(
                    r'ingress\s*\{[^{}]*'
                    r'from_port\s*=\s*22\b[^{}]*'
                    r'to_port\s*=\s*22\b[^{}]*'
                    r'protocol\s*=\s*"tcp"[^{}]*'
                    r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"',
                    final_content,
                    re.DOTALL
                )
            )
        )

        verified = (
            replacements > 0
            and exact_ssh_rule_passed
            and custom_passed
            and terraform_passed
        )

        return {
            "success": True,
            "verified": verified,
            "status": (
                "FIX_VERIFIED"
                if verified
                else "FIX_NOT_FULLY_VERIFIED"
            ),
            "original_project_modified": False,
            "target_file": target_file,
            "replacement_cidr": str(network),
            "replacements": replacements,
            "checks": {
                "targeted_ssh_rule": {
                    "passed": exact_ssh_rule_passed,
                    "replacements": replacements
                },
                "custom_scanner": {
                    "passed": custom_passed,
                    "remaining_public_findings": len(remaining_public)
                },
                "checkov": {
                    "completed": True,
                    "total_findings": len(checkov_findings),
                    "ssh_related_findings": len(ssh_checkov_findings)
                },
                "terraform": terraform_results
            },
            "message": (
                "The targeted SSH rule was restricted and all required "
                "verification checks passed."
                if verified
                else "The proposed fix did not pass all required checks."
            )
        }
