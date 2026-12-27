
def explain_finding_deterministically(finding: dict) -> dict:
    """
    Generate evidence-grounded explanations from scanner findings.

    Uses predefined rules, not an LLM.
    Does not claim that a vulnerability was exploited
    or that a proposed fix has been applied.
    """

    title = finding.get("title", "Unknown finding")
    title_lower = title.lower()
    category = finding.get("category", "")
    resource = finding.get("resource", "Not specified")
    severity = finding.get(
        "highest_severity",
        finding.get("severity", "UNKNOWN")
    )
    sources = finding.get("sources", [])
    evidence = finding.get("evidence", [])
    recommendation = finding.get("recommendation", "")

    # 1. Public network access
    if category == "PUBLIC_NETWORK_ACCESS":
        security_risk = (
            f"The scanners detected public network access "
            f"associated with {resource}. Inbound access may "
            "be reachable from outside the intended trusted "
            "network boundary."
        )
        potential_impact = (
            "Services exposed through this configuration may "
            "receive traffic from untrusted networks. The "
            "available evidence does not establish that an "
            "unauthorized party accessed the resource."
        )
        recommended_action = (
            "Restrict inbound access to trusted IP ranges, "
            "as recommended by the scanner."
        )

    # 2. Security group descriptions
    elif "security group and rule has a description" in title_lower:
        security_risk = (
            f"The scanner detected missing descriptions on "
            f"the security group or its rules associated with "
            f"{resource}."
        )
        potential_impact = (
            "Without descriptions, administrators may find it "
            "harder to understand why individual network rules "
            "exist and whether they are still required. "
            "This finding alone does not establish public exposure."
        )
        recommended_action = (
            "Add meaningful descriptions to security groups "
            "and their rules so their purpose is documented."
        )

    # 3. S3 access logging
    elif "s3 bucket has access logging enabled" in title_lower:
        security_risk = (
            f"The scanner detected that access logging is not "
            f"enabled for the S3 bucket resource {resource}."
        )
        potential_impact = (
            "Without access logs, investigating bucket access "
            "and reviewing historical activity may be more "
            "difficult. This finding does not establish that "
            "the bucket is publicly accessible."
        )
        recommended_action = (
            "Enable S3 bucket access logging and configure "
            "an appropriate destination for the logs."
        )

    # 4. S3 public access block
    elif "public access block" in title_lower:
        security_risk = (
            f"The scanner reported that a public access block "
            f"configuration may be missing for {resource}."
        )
        potential_impact = (
            "Without the appropriate S3 public access block "
            "settings, unintended public access configurations "
            "may be possible. This finding alone does not prove "
            "that the bucket is currently publicly accessible."
        )
        recommended_action = (
            "Configure the S3 public access block settings "
            "according to the organization's access requirements."
        )

    # 5. S3 event notifications
    elif "event notifications" in title_lower:
        security_risk = (
            f"The scanner reported that event notifications "
            f"may not be configured for {resource}."
        )
        potential_impact = (
            "Without event notifications, systems that depend "
            "on S3 object events may not receive the expected "
            "event-driven signals. This does not establish "
            "that other monitoring systems are absent."
        )
        recommended_action = (
            "Review the application's event-processing needs "
            "and configure appropriate S3 event notifications "
            "where required."
        )

    # 6. S3 lifecycle configuration
    elif "lifecycle configuration" in title_lower:
        security_risk = (
            f"The scanner reported that a lifecycle "
            f"configuration may be missing for {resource}."
        )
        potential_impact = (
            "Without lifecycle rules, objects may remain in "
            "their current storage classes longer than intended. "
            "This can affect storage costs and data-retention "
            "management."
        )
        recommended_action = (
            "Define lifecycle rules based on approved data "
            "retention, archival and deletion requirements."
        )

    # 7. Security group attachment
    elif "security groups are attached" in title_lower:
        security_risk = (
            f"The scanner reported that {resource} may not be "
            "attached to another resource."
        )
        potential_impact = (
            "An unattached security group may represent unused "
            "or outdated network configuration. This finding "
            "alone does not establish an active exposure or "
            "a security incident."
        )
        recommended_action = (
            "Verify whether the security group is required. "
            "If it is unused, review and remove it through "
            "the normal infrastructure change process."
        )

    # 8. S3 versioning
    elif "versioning enabled" in title_lower:
        security_risk = (
            f"The scanner reported that versioning may not be "
            f"enabled for {resource}."
        )
        potential_impact = (
            "Without versioning, recovering earlier object "
            "versions after accidental overwrites or deletions "
            "may be more difficult. Versioning alone is not "
            "a complete backup or disaster recovery strategy."
        )
        recommended_action = (
            "Enable S3 bucket versioning if required by the "
            "data recovery and retention policy."
        )

    # 9. Cross-region replication
    elif "cross-region replication" in title_lower:
        security_risk = (
            f"The scanner reported that cross-region replication "
            f"may not be configured for {resource}."
        )
        potential_impact = (
            "Without cross-region replication, a copy of the "
            "objects may not be available in another AWS region "
            "through this mechanism. This may affect resilience "
            "and recovery objectives."
        )
        recommended_action = (
            "Evaluate recovery requirements and configure "
            "cross-region replication when required."
        )

    # 10. S3 KMS encryption
    elif "encrypted with kms" in title_lower:
        security_risk = (
            f"The scanner reported that default KMS encryption "
            f"may not be configured for {resource}."
        )
        potential_impact = (
            "The bucket may not use the expected AWS KMS "
            "encryption configuration for stored objects. "
            "The available finding does not establish that "
            "data has been exposed."
        )
        recommended_action = (
            "Review the encryption policy and configure "
            "appropriate default server-side encryption "
            "using AWS KMS where required."
        )

    # 11. Safe generic fallback
    else:
        security_risk = (
            f"The scanner reported: {title}. "
            f"The affected resource is {resource}."
        )
        potential_impact = (
            "The available finding does not provide enough "
            "information to establish a specific impact. "
            "Further review of the Terraform configuration "
            "is required."
        )

        if recommendation and not recommendation.startswith("http"):
            recommended_action = recommendation
        else:
            recommended_action = (
                "Review the scanner finding and its associated "
                "documentation to determine the appropriate remediation."
            )

    return {
        "success": True,
        "explanation_type": "deterministic",
        "finding": title,
        "severity": severity,
        "resource": resource,
        "security_risk": security_risk,
        "potential_impact": potential_impact,
        "recommended_action": recommended_action,
        "evidence_sources": sources,
        "evidence_count": len(evidence),
        "verified": False,
        "review_required": True
    }
