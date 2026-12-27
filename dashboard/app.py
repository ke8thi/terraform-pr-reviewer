
import streamlit as st
import pandas as pd
import sqlite3
import json
import requests
import sys
from pathlib import Path

# ==========================================================
# 1. PROJECT CONFIGURATION AND IMPORTS
# ==========================================================

BASE_DIR = Path(__file__).resolve().parents[1]

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.ai.deterministic_explainer import (
    explain_finding_deterministically
)

DB_PATH = BASE_DIR / "reports" / "scans.db"
API_URL = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="Terraform PR Reviewer",
    page_icon="🛡️",
    layout="wide"
)


# ==========================================================
# 2. CUSTOM DASHBOARD STYLING
# ==========================================================

st.markdown(
    """
    <style>
    .main {
        padding-top: 1rem;
    }

    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }

    div[data-testid="stMetric"] {
        background-color: rgba(128, 128, 128, 0.08);
        border: 1px solid rgba(128, 128, 128, 0.2);
        padding: 16px;
        border-radius: 12px;
    }

    div[data-testid="stMetricLabel"] {
        font-weight: 600;
    }

    .risk-high {
        color: #dc2626;
        font-weight: bold;
    }

    .risk-medium {
        color: #d97706;
        font-weight: bold;
    }

    .risk-low {
        color: #16a34a;
        font-weight: bold;
    }
    </style>
    """,
    unsafe_allow_html=True
)


# ==========================================================
# 3. HELPER FUNCTIONS
# ==========================================================

def safe_count(value):
    try:
        if pd.isna(value):
            return 0
        return int(value)
    except (ValueError, TypeError):
        return 0


def is_missing(value):
    if value is None:
        return True

    if isinstance(value, str):
        return value.strip().lower() in ("", "nan", "none", "null")

    if isinstance(value, (list, dict)):
        return False

    try:
        return bool(pd.isna(value))
    except (ValueError, TypeError):
        return False


def display_value(value, fallback="Not available"):
    if is_missing(value):
        return fallback
    return str(value)


def get_risk_counts(data):
    if data.empty:
        return {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

    return {
        "CRITICAL": int((data["risk_level"] == "CRITICAL").sum()),
        "HIGH": int((data["risk_level"] == "HIGH").sum()),
        "MEDIUM": int((data["risk_level"] == "MEDIUM").sum()),
        "LOW": int((data["risk_level"] == "LOW").sum())
    }


def format_list(value):
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)

    if isinstance(value, str) and not is_missing(value):
        return value

    return "Not available"


def display_evidence(evidence):
    if is_missing(evidence):
        st.write("No additional evidence recorded.")
    elif isinstance(evidence, (dict, list)):
        st.json(evidence)
    else:
        st.code(str(evidence))


def get_ai_error_message(response):
    try:
        result = response.json()
    except ValueError:
        return response.text or "Unknown backend error."

    detail = result.get("detail", result.get("message", result))

    if isinstance(detail, dict):
        reason = detail.get("reason")
        message = detail.get("message")

        if reason:
            return str(reason)

        if message:
            return str(message)

    return str(detail)


# ==========================================================
# 4. DASHBOARD HEADER
# ==========================================================

st.title("🛡️ Terraform PR Reviewer")

st.caption(
    "AI-Powered Infrastructure Security, Risk Analysis "
    "& Cost Review Platform"
)

st.markdown(
    """
    Review Terraform infrastructure changes, detect security
    vulnerabilities, evaluate infrastructure risk, and verify
    proposed security fixes before deployment.
    """
)

st.divider()


# ==========================================================
# 5. LOAD SCAN HISTORY
# ==========================================================

if not DB_PATH.exists():
    st.warning(
        "No scan database found. Run a Terraform scan using the API first."
    )
    st.stop()

try:
    with sqlite3.connect(DB_PATH) as connection:
        history = pd.read_sql_query(
            """
            SELECT *
            FROM scan_reports
            ORDER BY created_at DESC
            """,
            connection
        )

except Exception as error:
    st.error(f"Unable to load scan history: {error}")
    st.stop()


if history.empty:
    st.info("No scan reports are available yet.")
    st.stop()


latest = history.iloc[0]

try:
    report = json.loads(latest["report_json"])
except (ValueError, TypeError):
    st.error("The latest scan report contains invalid JSON.")
    st.stop()


findings_list = report.get("findings", [])

if not isinstance(findings_list, list):
    findings_list = []

findings = pd.DataFrame(findings_list)


# ==========================================================
# 6. PREPARE FINDING DATA
# ==========================================================

if not findings.empty:

    default_columns = {
        "severity": "INFO",
        "risk_score": 0,
        "risk_level": "NOT SCORED",
        "risk_factors": None,
        "sources": None,
        "title": "Untitled finding",
        "file": "Unknown",
        "recommendation": "No recommendation available",
        "resource": "Not specified"
    }

    for column, default_value in default_columns.items():
        if column not in findings.columns:
            findings[column] = default_value

    findings["risk_score"] = pd.to_numeric(
        findings["risk_score"],
        errors="coerce"
    ).fillna(0)

    findings["severity"] = (
        findings["severity"]
        .fillna("INFO")
        .astype(str)
        .str.upper()
    )

    findings["risk_level"] = (
        findings["risk_level"]
        .fillna("NOT SCORED")
        .astype(str)
        .str.upper()
    )

    findings = findings.sort_values(
        by="risk_score",
        ascending=False
    ).reset_index(drop=True)


# ==========================================================
# 7. LATEST SCAN OVERVIEW
# ==========================================================

st.subheader("📊 Latest Scan Overview")

total_findings = safe_count(latest.get("total_findings", 0))
critical = safe_count(latest.get("critical", 0))
high = safe_count(latest.get("high", 0))
medium = safe_count(latest.get("medium", 0))
low = safe_count(latest.get("low", 0))

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Findings", total_findings)
col2.metric("Critical", critical)
col3.metric("High", high)
col4.metric("Medium", medium)
col5.metric("Low", low)

st.divider()


# ==========================================================
# 8. RISK SCORE OVERVIEW
# ==========================================================

st.subheader("🎯 Infrastructure Risk Assessment")

risk_counts = get_risk_counts(findings)

if not findings.empty:

    average_risk = round(findings["risk_score"].mean(), 1)
    maximum_risk = int(findings["risk_score"].max())
    highest_risk_level = findings.iloc[0]["risk_level"]

else:

    average_risk = 0
    maximum_risk = 0
    highest_risk_level = "N/A"


risk_col1, risk_col2, risk_col3, risk_col4 = st.columns(4)

risk_col1.metric(
    "Average Risk Score",
    f"{average_risk}/100"
)

risk_col2.metric(
    "Maximum Risk Score",
    f"{maximum_risk}/100"
)

risk_col3.metric(
    "Highest Risk Level",
    highest_risk_level
)

risk_col4.metric(
    "High + Critical Risks",
    risk_counts["HIGH"] + risk_counts["CRITICAL"]
)

st.caption(
    "Risk scores are calculated using the platform's current "
    "heuristic risk-scoring model. They are prioritization estimates, "
    "not formal CVSS scores."
)

st.divider()


# ==========================================================
# 9. SEVERITY AND RISK DISTRIBUTION
# ==========================================================

left, right = st.columns(2)

with left:

    st.subheader("🚨 Severity Distribution")

    severity_data = pd.DataFrame({
        "Severity": ["Critical", "High", "Medium", "Low"],
        "Count": [critical, high, medium, low]
    })

    st.bar_chart(
        severity_data.set_index("Severity")
    )


with right:

    st.subheader("🎯 Risk-Level Distribution")

    risk_data = pd.DataFrame({
        "Risk Level": ["Critical", "High", "Medium", "Low"],
        "Count": [
            risk_counts["CRITICAL"],
            risk_counts["HIGH"],
            risk_counts["MEDIUM"],
            risk_counts["LOW"]
        ]
    })

    st.bar_chart(
        risk_data.set_index("Risk Level")
    )

st.divider()


# ==========================================================
# 10. SCAN INFORMATION
# ==========================================================

st.subheader("📁 Scan Information")

info1, info2, info3, info4 = st.columns(4)

info1.write("**Project**")
info1.write(display_value(latest.get("project")))

info2.write("**Scan ID**")
info2.write(display_value(latest.get("scan_id")))

info3.write("**Created At**")
info3.write(display_value(latest.get("created_at")))

info4.write("**Total Scans**")
info4.write(str(len(history)))

st.divider()


# ==========================================================
# 11. PRIORITY RANKING
# ==========================================================

st.subheader("🏆 Security Risk Priority Ranking")

st.caption(
    "Findings are ranked by risk score so reviewers can focus "
    "on the most important infrastructure risks first."
)

if not findings.empty:

    priority_data = findings.copy()

    priority_data.insert(
        0,
        "Priority",
        range(1, len(priority_data) + 1)
    )

    priority_columns = [
        "Priority",
        "title",
        "severity",
        "risk_score",
        "risk_level",
        "file",
        "resource"
    ]

    priority_columns = [
        column
        for column in priority_columns
        if column in priority_data.columns
    ]

    st.dataframe(
        priority_data[priority_columns],
        width="stretch",
        hide_index=True
    )

else:

    st.success("No security findings detected in this scan.")

st.divider()


# ==========================================================
# 12. DETAILED FINDING EXPLORER
# ==========================================================

st.subheader("🔍 Detailed Security Finding Explorer")

if not findings.empty:

    for index, finding in findings.iterrows():

        title = display_value(
            finding.get("title"),
            "Untitled finding"
        )

        risk_level = display_value(
            finding.get("risk_level"),
            "NOT SCORED"
        )

        risk_score = safe_count(finding.get("risk_score", 0))

        severity = display_value(
            finding.get("severity"),
            "INFO"
        )

        with st.expander(
            f"#{index + 1} | {title} | "
            f"Risk: {risk_score}/100 ({risk_level})"
        ):

            # --------------------------------------------------
            # FINDING OVERVIEW
            # --------------------------------------------------

            detail1, detail2, detail3 = st.columns(3)

            detail1.metric("Severity", severity)
            detail2.metric("Risk Score", f"{risk_score}/100")
            detail3.metric("Risk Level", risk_level)

            st.markdown("**Affected File**")
            st.code(display_value(finding.get("file"), "Unknown"))

            st.markdown("**Affected Resource**")
            st.write(
                display_value(
                    finding.get("resource"),
                    "Not specified"
                )
            )

            # --------------------------------------------------
            # SCANNER CHECK ID
            # --------------------------------------------------

            check_id = finding.get("check_id")

            if not is_missing(check_id):
                st.markdown("**Scanner Check ID**")
                st.write(str(check_id))

            # --------------------------------------------------
            # COMPANY POLICY
            # --------------------------------------------------

            policy = finding.get("policy")

            if not is_missing(policy):
                st.markdown("**Company Policy**")
                st.write(str(policy))

            # --------------------------------------------------
            # DETECTION SOURCES
            # --------------------------------------------------

            st.markdown("**Detection Sources**")
            st.write(format_list(finding.get("sources")))

            # --------------------------------------------------
            # RISK FACTORS
            # --------------------------------------------------

            st.markdown("**Risk Factors**")

            factors = finding.get("risk_factors")

            if isinstance(factors, list) and factors:

                for factor in factors:
                    st.write(f"• {factor}")

            else:

                st.write(
                    "Risk factors are not available for this finding."
                )

            # --------------------------------------------------
            # EVIDENCE
            # --------------------------------------------------

            st.markdown("**Evidence**")
            display_evidence(finding.get("evidence"))

            # --------------------------------------------------
            # SCANNER RECOMMENDATION
            # --------------------------------------------------

            st.markdown("**Scanner Recommendation**")

            recommendation = display_value(
                finding.get("recommendation"),
                "No recommendation available."
            )

            st.info(recommendation)

            # ==================================================
            # 13. DETERMINISTIC SECURITY EXPLANATION
            # ==================================================

            st.divider()

            st.markdown("### 🛡️ Security Risk Analysis")

            try:

                explanation = explain_finding_deterministically(
                    finding.to_dict()
                )

                st.markdown("#### 🔎 Security Risk Explanation")

                st.write(
                    explanation.get(
                        "security_risk",
                        "Explanation unavailable."
                    )
                )

                st.markdown("#### ⚠️ Potential Impact")

                st.write(
                    explanation.get(
                        "potential_impact",
                        "Potential impact unavailable."
                    )
                )

                st.markdown("#### 🔧 Recommended Action")

                st.success(
                    explanation.get(
                        "recommended_action",
                        "No action available."
                    )
                )

                explanation_col1, explanation_col2 = st.columns(2)

                explanation_col1.metric(
                    "Evidence Count",
                    explanation.get("evidence_count", 0)
                )

                explanation_col2.metric(
                    "Explanation Type",
                    "Deterministic"
                )

                st.markdown("**Evidence Sources**")

                st.write(
                    format_list(
                        explanation.get("evidence_sources")
                    )
                )

                st.warning(
                    "This explanation is generated using predefined "
                    "rules and scanner evidence. Human review is required. "
                    "It does not prove that a vulnerability was exploited "
                    "or that a fix has been applied."
                )

            except Exception as error:

                st.error(
                    f"Unable to generate the deterministic explanation: {error}"
                )

            # ==================================================
            # 14. SUPPLEMENTARY LOCAL AI ANALYSIS
            # ==================================================

            st.divider()

            st.markdown("### 🤖 Supplementary Local AI Analysis")

            st.write(
                "Use the locally running Ollama model to obtain "
                "an additional explanation of this finding."
            )

            st.caption(
                "Deterministic analysis above remains the primary "
                "explanation. Local AI output is supplementary and "
                "must pass the response safety validator."
            )

            if st.button(
                "✨ Explain this finding with Local AI",
                key=f"explain_finding_{index}",
                use_container_width=True
            ):

                payload = {
                    "severity": severity,
                    "title": title,
                    "file": display_value(
                        finding.get("file"),
                        "Unknown file"
                    ),
                    "recommendation": recommendation,
                    "resource": display_value(
                        finding.get("resource"),
                        "Not specified"
                    )
                }

                try:

                    with st.spinner(
                        "🧠 Local AI is analyzing this security finding..."
                    ):

                        response = requests.post(
                            f"{API_URL}/api/v1/explain",
                            json=payload,
                            timeout=180
                        )

                    if response.status_code == 200:

                        result = response.json()

                        ai_explanation = result.get("ai_explanation")

                        if not ai_explanation:
                            st.warning(
                                "The backend returned no AI explanation. "
                                "Use the deterministic explanation above."
                            )

                        else:

                            st.success("AI analysis completed!")

                            st.markdown("#### 📝 AI Security Explanation")

                            st.markdown(ai_explanation)

                            ai_col1, ai_col2 = st.columns(2)

                            ai_col1.metric(
                                "AI Model",
                                result.get("model", "Local Ollama")
                            )

                            ai_col2.metric(
                                "Fix Verified",
                                "No"
                            )

                            st.warning(
                                "AI-generated recommendations require "
                                "human factual review. The suggested "
                                "Terraform configuration has not been "
                                "automatically applied or verified."
                            )

                    else:

                        error_detail = get_ai_error_message(response)

                        st.warning(
                            "The supplementary AI explanation was rejected "
                            "or could not be generated."
                        )

                        st.error(f"Reason: {error_detail}")

                        st.info(
                            "Your deterministic security explanation "
                            "above is still available and remains the "
                            "primary analysis."
                        )

                except requests.exceptions.Timeout:

                    st.warning(
                        "The local AI request timed out. The deterministic "
                        "explanation remains available."
                    )

                except requests.exceptions.ConnectionError:

                    st.warning(
                        "Cannot connect to FastAPI. Make sure the backend "
                        "is running. The deterministic explanation remains "
                        "available."
                    )

                except requests.exceptions.RequestException as error:

                    st.error(f"AI request failed: {error}")

                except ValueError:

                    st.error(
                        "The backend returned an invalid response. "
                        "Use the deterministic explanation above."
                    )

else:

    st.success("No security findings detected.")

st.divider()

# ==========================================================
# COST_ESTIMATION_DASHBOARD_SECTION
# ==========================================================

st.divider()
st.header("💰 Infrastructure Cost Estimation")

st.write(
    "Estimate monthly infrastructure costs and inspect resource-level "
    "cost components and FinOps policy findings using Infracost."
)

st.caption(
    "Enter a Terraform project directory containing .tf files. "
    "Supported locations: your Ubuntu home directory and this application."
)

default_cost_directory = str(
    BASE_DIR / "terraform_samples" / "insecure"
)

cost_directory = st.text_input(
    "Terraform project directory",
    value=default_cost_directory,
    key="infracost_project_directory"
)

if st.button(
    "💰 Estimate Infrastructure Cost",
    key="run_infracost_estimation",
    use_container_width=True
):

    try:
        with st.spinner(
            "Infracost is analyzing your Terraform infrastructure..."
        ):

            cost_response = requests.post(
                f"{API_URL}/api/v1/cost",
                params={"directory": cost_directory},
                timeout=200
            )

        if cost_response.status_code == 200:
            st.session_state["infracost_result"] = (
                cost_response.json().get("cost_analysis", {})
            )
            st.session_state["infracost_error"] = None

        else:
            try:
                detail = cost_response.json().get(
                    "detail",
                    cost_response.text
                )
            except ValueError:
                detail = cost_response.text

            st.session_state["infracost_error"] = str(detail)
            st.session_state.pop("infracost_result", None)

    except requests.exceptions.Timeout:
        st.session_state["infracost_error"] = (
            "The cost analysis timed out. Try a smaller Terraform project."
        )
        st.session_state.pop("infracost_result", None)

    except requests.exceptions.ConnectionError:
        st.session_state["infracost_error"] = (
            "Cannot connect to FastAPI. Start the backend and try again."
        )
        st.session_state.pop("infracost_result", None)

    except requests.exceptions.RequestException as error:
        st.session_state["infracost_error"] = str(error)
        st.session_state.pop("infracost_result", None)


cost_error = st.session_state.get("infracost_error")

if cost_error:
    st.error(f"Cost analysis failed: {cost_error}")

cost_result = st.session_state.get("infracost_result")

if cost_result:

    cost_summary = cost_result.get("summary", {})
    currency = cost_result.get("currency", "USD")
    monthly_cost = float(
        cost_summary.get("total_monthly_cost", 0) or 0
    )

    st.success("Infrastructure cost analysis completed.")

    st.subheader("📊 Cost Overview")

    cost_col1, cost_col2, cost_col3 = st.columns(3)

    cost_col1.metric(
        "Estimated Monthly Cost",
        f"{currency} {monthly_cost:,.2f}"
    )

    cost_col2.metric(
        "Estimated Annual Cost",
        f"{currency} {monthly_cost * 12:,.2f}"
    )

    cost_col3.metric(
        "Total Resources",
        cost_summary.get("resource_count", 0)
    )

    resource_col1, resource_col2, resource_col3 = st.columns(3)

    resource_col1.metric(
        "Costed Resources",
        cost_summary.get("costed_resources", 0)
    )

    resource_col2.metric(
        "Free Resources",
        cost_summary.get("free_resources", 0)
    )

    resource_col3.metric(
        "Projects",
        cost_summary.get("project_count", 0)
    )

    st.caption(
        "Annual cost is a simple 12-month projection of the current monthly "
        "estimate, not a guarantee of future charges."
    )

    st.divider()
    st.subheader("🧱 Resource Cost Breakdown")

    resource_rows = []

    for resource in cost_result.get("resources", []):
        resource_rows.append({
            "Project": resource.get("project"),
            "Resource": resource.get("name"),
            "Type": resource.get("type"),
            "Monthly Cost": resource.get("monthly_cost", 0),
            "Free": resource.get("is_free"),
            "Supported": resource.get("is_supported")
        })

    if resource_rows:
        st.dataframe(
            pd.DataFrame(resource_rows),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No resource-level cost records were returned.")

    st.subheader("🔍 Cost Component Details")

    for resource in cost_result.get("resources", []):

        components = resource.get("cost_components", [])

        if components:
            with st.expander(
                f"{resource.get('name')} — "
                f"{currency} {resource.get('monthly_cost', 0):,.4f}"
            ):
                st.dataframe(
                    pd.DataFrame(components),
                    use_container_width=True,
                    hide_index=True
                )

    st.divider()
    st.subheader("⚙️ FinOps Policy Findings")

    finops_findings = cost_result.get("finops_findings", [])

    if finops_findings:
        for finding in finops_findings:
            with st.expander(
                f"⚠️ {finding.get('policy_name', 'FinOps policy')}"
            ):
                st.write(finding.get("message", "No policy description."))
                st.write("Affected resources:")
                st.write(finding.get("resources", []))
    else:
        st.success("No failing FinOps policy findings were returned.")

    st.subheader("🏷️ Tagging Policy Findings")

    tagging_findings = cost_result.get("tagging_findings", [])

    if tagging_findings:
        for finding in tagging_findings:
            with st.expander(
                f"⚠️ {finding.get('policy_name', 'Tagging policy')}"
            ):
                st.write(finding.get("message", "No policy description."))
                st.write("Affected resources:")
                st.json(finding.get("resources", []))
    else:
        st.success("No failing tagging policy findings were returned.")

    st.divider()

    st.info(cost_result.get("estimate_note", "Review cost assumptions."))
