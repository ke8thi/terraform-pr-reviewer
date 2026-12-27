
import pytest

from backend.scanner import fix_verifier


INSECURE_TERRAFORM = '''
resource "aws_security_group" "demo" {
    ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
    }
}
'''


def create_terraform_file(tmp_path, content=INSECURE_TERRAFORM):
    terraform_file = tmp_path / "main.tf"
    terraform_file.write_text(content)
    return terraform_file


def mock_successful_checks(monkeypatch):
    monkeypatch.setattr(
        fix_verifier,
        "scan_terraform",
        lambda directory: []
    )

    monkeypatch.setattr(
        fix_verifier,
        "run_checkov",
        lambda directory: []
    )

    monkeypatch.setattr(
        fix_verifier,
        "validate_terraform",
        lambda directory: {"success": True}
    )


def test_preview_generates_fix_without_modifying_original(tmp_path):
    terraform_file = create_terraform_file(tmp_path)

    original = terraform_file.read_text()

    result = fix_verifier.preview_public_ssh_fix(
        str(tmp_path),
        "main.tf",
        "10.0.0.0/24"
    )

    assert result["success"] is True
    assert result["preview_only"] is True
    assert result["original_project_modified"] is False
    assert result["replacements"] == 1

    assert 'cidr_blocks = ["10.0.0.0/24"]' in result["proposed_content"]
    assert terraform_file.read_text() == original


def test_verifies_successful_ssh_fix(tmp_path, monkeypatch):
    create_terraform_file(tmp_path)
    mock_successful_checks(monkeypatch)

    result = fix_verifier.verify_public_ssh_fix(
        str(tmp_path),
        "main.tf",
        "10.0.0.0/24"
    )

    assert result["success"] is True
    assert result["verified"] is True
    assert result["status"] == "FIX_VERIFIED"
    assert result["checks"]["targeted_ssh_rule"]["passed"] is True
    assert result["checks"]["custom_scanner"]["passed"] is True
    assert result["checks"]["terraform"]["success"] is True


def test_verification_fails_if_public_access_remains(
    tmp_path,
    monkeypatch
):
    create_terraform_file(tmp_path)

    monkeypatch.setattr(
        fix_verifier,
        "scan_terraform",
        lambda directory: [
            {
                "severity": "HIGH",
                "title": "Public network access detected"
            }
        ]
    )

    monkeypatch.setattr(
        fix_verifier,
        "run_checkov",
        lambda directory: []
    )

    monkeypatch.setattr(
        fix_verifier,
        "validate_terraform",
        lambda directory: {"success": True}
    )

    result = fix_verifier.verify_public_ssh_fix(
        str(tmp_path),
        "main.tf",
        "10.0.0.0/24"
    )

    assert result["verified"] is False
    assert result["status"] == "FIX_NOT_FULLY_VERIFIED"
    assert result["checks"]["custom_scanner"]["passed"] is False


def test_verification_fails_if_terraform_validation_fails(
    tmp_path,
    monkeypatch
):
    create_terraform_file(tmp_path)

    monkeypatch.setattr(
        fix_verifier,
        "scan_terraform",
        lambda directory: []
    )

    monkeypatch.setattr(
        fix_verifier,
        "run_checkov",
        lambda directory: []
    )

    monkeypatch.setattr(
        fix_verifier,
        "validate_terraform",
        lambda directory: {"success": False}
    )

    result = fix_verifier.verify_public_ssh_fix(
        str(tmp_path),
        "main.tf",
        "10.0.0.0/24"
    )

    assert result["verified"] is False
    assert result["status"] == "FIX_NOT_FULLY_VERIFIED"
    assert result["checks"]["terraform"]["success"] is False


def test_rejects_invalid_public_cidr(tmp_path):
    create_terraform_file(tmp_path)

    with pytest.raises(ValueError, match="public all-addresses CIDR"):
        fix_verifier.preview_public_ssh_fix(
            str(tmp_path),
            "main.tf",
            "0.0.0.0/0"
        )


def test_rejects_file_without_public_ssh_rule(tmp_path):
    create_terraform_file(
        tmp_path,
        '''
resource "aws_security_group" "demo" {
    ingress {
        from_port   = 443
        to_port     = 443
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
    }
}
'''
    )

    with pytest.raises(ValueError, match="No public SSH ingress rule"):
        fix_verifier.preview_public_ssh_fix(
            str(tmp_path),
            "main.tf",
            "10.0.0.0/24"
        )
