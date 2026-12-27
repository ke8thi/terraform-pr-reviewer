
from backend.scanner.terraform_scanner import scan_terraform


def test_detects_public_access(tmp_path):
    terraform_file = tmp_path / "main.tf"

    terraform_file.write_text("""
    resource "aws_security_group" "example" {
        cidr_blocks = ["0.0.0.0/0"]
    }
    """)

    findings = scan_terraform(str(tmp_path))

    assert any(
        finding["title"] == "Public network access detected"
        for finding in findings
    )
