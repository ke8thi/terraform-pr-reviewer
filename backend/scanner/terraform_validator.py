
import subprocess
import shutil


def run_command(command, directory, timeout=300):
    try:
        result = subprocess.run(
            command,
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        return {
            "success": result.returncode == 0,
            "exit_code": result.returncode,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "exit_code": -1,
            "output": "",
            "error": "Command timed out."
        }


def validate_terraform(directory):
    if not shutil.which("terraform"):
        return {
            "success": False,
            "error": "Terraform CLI is not installed."
        }

    results = {}

    # 1. Check Terraform formatting
    results["format"] = run_command(
        ["terraform", "fmt", "-check", "-recursive"],
        directory
    )

    # 2. Initialize Terraform without remote backend
    results["init"] = run_command(
        [
            "terraform", "init",
            "-backend=false",
            "-input=false",
            "-no-color"
        ],
        directory
    )

    # 3. Validate configuration only if initialization succeeds
    if results["init"]["success"]:
        results["validate"] = run_command(
            ["terraform", "validate", "-no-color"],
            directory
        )
    else:
        results["validate"] = {
            "success": False,
            "output": "",
            "error": "Skipped because Terraform initialization failed."
        }

    results["success"] = (
        results["init"]["success"]
        and results["validate"]["success"]
    )

    return results
