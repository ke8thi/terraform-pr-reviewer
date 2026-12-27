
import re
from pathlib import Path


def extract_terraform_resources(file_path):
    """
    Extract Terraform resource blocks and their addresses.

    Example:
    resource "aws_security_group" "insecure_sg" {
        ...
    }

    Resource address:
    aws_security_group.insecure_sg
    """

    content = Path(file_path).read_text(errors="ignore")

    resources = []

    pattern = re.compile(
        r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{'
    )

    for match in pattern.finditer(content):

        resource_type = match.group(1)
        resource_name = match.group(2)

        opening_brace = content.find("{", match.start())

        depth = 0
        closing_brace = None

        for index in range(opening_brace, len(content)):

            if content[index] == "{":
                depth += 1

            elif content[index] == "}":
                depth -= 1

                if depth == 0:
                    closing_brace = index + 1
                    break

        if closing_brace is None:
            continue

        resources.append({
            "resource": f"{resource_type}.{resource_name}",
            "resource_type": resource_type,
            "resource_name": resource_name,
            "content": content[match.start():closing_brace]
        })

    return resources
