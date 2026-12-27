def calculate_risk(finding):
    score = 0
    factors = []

    # 1. Severity: maximum 50 points
    severity_scores = {
        "INFO": 0,
        "LOW": 10,
        "MEDIUM": 25,
        "HIGH": 40,
        "CRITICAL": 50
    }

    severity = str(finding.get("severity", "INFO")).upper()
    severity_points = severity_scores.get(severity, 0)

    score += severity_points
    factors.append(f"Severity: {severity_points}/50")

    # 2. Public exposure: maximum 25 points
    category = str(finding.get("category", "")).upper()
    title = str(finding.get("title", "")).lower()

    exposure_points = 0

    if category == "PUBLIC_NETWORK_ACCESS" or "public network" in title:
        exposure_points = 25
        factors.append("Public network exposure detected")

    score += exposure_points

    # 3. Sensitive resource: maximum 15 points
    resource = str(finding.get("resource", "")).lower()

    combined_text = (
        title + " " +
        str(finding.get("recommendation", "")).lower() + " " +
        resource
    )

    sensitivity_points = 0

    sensitive_keywords = [
        "s3", "bucket", "database", "rds",
        "iam", "secret", "kms", "storage"
    ]

    if any(keyword in combined_text for keyword in sensitive_keywords):
        sensitivity_points = 15
        factors.append("Sensitive infrastructure resource involved")

    score += sensitivity_points

    # 4. Business impact: maximum 10 points
    impact_points = 0

    if severity == "CRITICAL":
        impact_points = 15
        factors.append("Critical business impact")

    elif severity == "HIGH":
        impact_points = 10
        factors.append("Potentially significant business impact")

    score += impact_points

    score = min(score, 100)

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 60:
        risk_level = "HIGH"
    elif score >= 35:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    result = finding.copy()
    result["risk_score"] = score
    result["risk_level"] = risk_level
    result["risk_factors"] = factors

    return result


def score_findings(findings):
    return [calculate_risk(finding) for finding in findings]
