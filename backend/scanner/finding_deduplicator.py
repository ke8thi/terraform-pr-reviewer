
import re
from collections import defaultdict


SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
    "ERROR": 5
}


def identify_finding_category(finding):
    """
    Identify the underlying security issue using
    scanner titles, policy IDs and recommendations.
    """

    text = " ".join([
        str(finding.get("title", "")),
        str(finding.get("recommendation", "")),
        str(finding.get("policy", "")),
        str(finding.get("check_id", ""))
    ]).lower()

    if (
        "company-001" in text
        or "public ssh" in text
        or "unrestricted ssh" in text
        or "port 22" in text
        or "public network access" in text
        or "0.0.0.0/0" in text
        or (
            "security group" in text
            and (
                "publicly accessible" in text
                or "public access" in text
            )
        )
    ):
        return "PUBLIC_NETWORK_ACCESS"

    if (
        "company-002" in text
        or "s3 encryption" in text
        or "bucket encryption" in text
    ):
        return "MISSING_STORAGE_ENCRYPTION"

    if (
        "company-003" in text
        or "mandatory resource tags" in text
        or "missing tags" in text
    ):
        return "MISSING_RESOURCE_TAGS"

    if (
        "hardcoded secret" in text
        or "password" in text
        or "access_key" in text
        or "secret" in text
    ):
        return "HARDCODED_SECRET"

    if (
        "storage encryption disabled" in text
        or "encryption disabled" in text
    ):
        return "STORAGE_ENCRYPTION_DISABLED"

    # Unknown issues are not merged just because
    # they have similar titles.
    title = re.sub(
        r"[^a-z0-9]+",
        "_",
        str(finding.get("title", "unknown")).lower()
    ).strip("_")

    return f"OTHER:{title}"


def get_finding_identity(finding):
    category = identify_finding_category(finding)

    resource = str(finding.get("resource", "")).strip().lower()

    if resource:
        return category, "resource", resource

    # Conservative fallback when resource identity is unavailable.
    file_name = str(finding.get("file", "unknown"))
    normalized_file = (
        file_name.replace("\\", "/").split("/")[-1].lower()
    )

    title = re.sub(
        r"[^a-z0-9]+",
        "_",
        str(finding.get("title", "unknown")).lower()
    ).strip("_")

    check_id = str(finding.get("check_id", "")).strip().lower()

    return category, "fallback", normalized_file, check_id, title


def deduplicate_findings(findings):
    """
    Consolidate duplicate findings while preserving
    all original scanner evidence.
    """

    grouped_findings = defaultdict(list)

    for finding in findings:
        identity = get_finding_identity(finding)
        grouped_findings[identity].append(finding)

    consolidated = []

    for identity, evidence_list in grouped_findings.items():

        # Select the finding with the highest severity.
        primary = max(
            evidence_list,
            key=lambda item: SEVERITY_RANK.get(
                str(item.get("severity", "INFO")).upper(),
                0
            )
        )

        result = primary.copy()

        # Preserve the individual scanner evidence.
        sources = []

        for evidence in evidence_list:
            source = evidence.get("source", "Unknown")

            if source not in sources:
                sources.append(source)

        result["category"] = identity[0]
        result["sources"] = sources
        result["occurrence_count"] = len(evidence_list)
        result["evidence"] = [
            item.copy() for item in evidence_list
        ]
        result["highest_severity"] = str(
            primary.get("severity", "INFO")
        ).upper()

        consolidated.append(result)

    return consolidated
