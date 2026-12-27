
from backend.scanner.terraform_scanner import scan_terraform


def write_terraform(tmp_path, content):
    terraform_file = tmp_path / "main.tf"
    terraform_file.write_text(content)
    return str(tmp_path)


def has_public_access_finding(findings):
    return any(
        finding["title"] == "Public network access detected"
        for finding in findings
    )


def test_detects_public_ssh_ingress(tmp_path):
    directory = write_terraform(tmp_path, """
    resource "aws_security_group" "example" {
        ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
        }
    }
    """)

    findings = scan_terraform(directory)

    assert has_public_access_finding(findings)


def test_allows_restricted_ssh_ingress(tmp_path):
    directory = write_terraform(tmp_path, """
    resource "aws_security_group" "example" {
        ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["10.0.0.0/24"]
        }
    }
    """)

    findings = scan_terraform(directory)

    assert not has_public_access_finding(findings)


def test_ignores_open_outbound_egress(tmp_path):
    directory = write_terraform(tmp_path, """
    resource "aws_security_group" "example" {
        egress {
            from_port   = 0
            to_port     = 0
            protocol    = "-1"
            cidr_blocks = ["0.0.0.0/0"]
        }
    }
    """)

    findings = scan_terraform(directory)

    assert not has_public_access_finding(findings)


def test_detects_public_non_ssh_ingress(tmp_path):
    directory = write_terraform(tmp_path, """
    resource "aws_security_group" "example" {
        ingress {
            from_port   = 443
            to_port     = 443
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
        }
    }
    """)

    findings = scan_terraform(directory)

    assert has_public_access_finding(findings)
