
from backend.policies.policy_engine import check_company_policies


def write_terraform(tmp_path, content):
    terraform_file = tmp_path / "main.tf"
    terraform_file.write_text(content)
    return str(tmp_path)


def has_public_ssh_policy(findings):
    return any(
        finding.get("policy") == "COMPANY-001"
        for finding in findings
    )


def test_blocks_public_ssh(tmp_path):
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

    findings = check_company_policies(directory)

    assert has_public_ssh_policy(findings)


def test_allows_restricted_ssh(tmp_path):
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

    findings = check_company_policies(directory)

    assert not has_public_ssh_policy(findings)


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

    findings = check_company_policies(directory)

    assert not has_public_ssh_policy(findings)
