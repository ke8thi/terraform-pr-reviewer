
import streamlit as st
import pandas as pd
import sqlite3
import json
import requests
import difflib
from pathlib import Path


# ==========================================================
# 1. PAGE CONFIGURATION
# ==========================================================

st.set_page_config(
    page_title="Terraform PR Reviewer",
    page_icon="🛡️",
    layout="wide"
)

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = BASE_DIR / "reports" / "scans.db"
API_URL = "http://127.0.0.1:8000"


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
# 3. DASHBOARD HEADER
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
# 4. LOAD SCAN HISTORY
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
# 5. PREPARE FINDING DATA
# ==========================================================

if not findings.empty:

    if "severity" not in findings.columns:
        findings["severity"] = "INFO"

    if "risk_score" not in findings.columns:
        findings["risk_score"] = 0

    if "risk_level" not in findings.columns:
        findings["risk_level"] = "NOT SCORED"

    if "risk_factors" not in findings.columns:
        findings["risk_factors"] = None

    if "sources" not in findings.columns:
        findings["sources"] = None

    if "title" not in findings.columns:
        findings["title"] = "Untitled finding"

    if "file" not in findings.columns:
        findings["file"] = "Unknown"

    if "recommendation" not in findings.columns:
        findings["recommendation"] = "No recommendation available"

    if "resource" not in findings.columns:
        findings["resource"] = "Not specified"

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
# 6. HELPER FUNCTIONS
# ==========================================================

def safe_count(value):
    try:
        return int(value)
    except (ValueError, TypeError):
        return 0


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

    if isinstance(value, str):
        return value

    return "Not available"


# ==========================================================
# 7. LATEST SCAN OVERVIEW
# ==========================================================

st.subheader("📊 Latest Scan Overview")

total_findings = safe_count(latest["total_findings"])
critical = safe_count(latest["critical"])
high = safe_count(latest["high"])
medium = safe_count(latest["medium"])
low = safe_count(latest["low"])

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

if not findings.empty and "risk_score" in findings.columns:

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
        "Count": [
            critical,
            high,
            medium,
            low
        ]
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
info1.write(str(latest["project"]))

info2.write("**Scan ID**")
info2.write(str(latest["scan_id"]))

info3.write("**Created At**")
info3.write(str(latest["created_at"]))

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
# 12. DETAILED FINDING EXPLORER + LOCAL AI ANALYSIS
# ==========================================================

st.subheader("🔍 Detailed Security Finding Explorer")

if not findings.empty:

    for index, finding in findings.iterrows():

        title = str(finding.get("title", "Untitled finding"))
        risk_level = str(finding.get("risk_level", "NOT SCORED"))
        risk_score = safe_count(finding.get("risk_score", 0))
        severity = str(finding.get("severity", "INFO"))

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
            st.code(str(finding.get("file", "Unknown")))

            st.markdown("**Affected Resource**")
            st.write(str(finding.get("resource", "Not specified")))

            if finding.get("check_id"):
                st.markdown("**Scanner Check ID**")
                st.write(str(finding.get("check_id")))

            if finding.get("policy"):
                st.markdown("**Company Policy**")
                st.write(str(finding.get("policy")))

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
                st.write("Risk factors are not available for this finding.")

            # --------------------------------------------------
            # EVIDENCE
            # --------------------------------------------------

            st.markdown("**Evidence**")

            evidence = finding.get("evidence")

            if evidence:
                st.code(str(evidence))
            else:
                st.write("No additional evidence recorded.")

            # --------------------------------------------------
            # EXISTING RECOMMENDATION
            # --------------------------------------------------

            st.markdown("**Recommended Action**")

            recommendation = str(
                finding.get(
                    "recommendation",
                    "No recommendation available."
                )
            )

            st.info(recommendation)

            # ==================================================
            # LOCAL AI SECURITY ANALYSIS
            # ==================================================

            st.divider()

            st.markdown("### 🤖 AI Security Analysis")

            st.write(
                "Use the locally running Ollama model to understand "
                "this vulnerability, its impact and possible remediation."
            )

            if st.button(
                "✨ Explain this finding with Local AI",
                key=f"explain_finding_{index}",
                use_container_width=True
            ):

                payload = {
                    "severity": severity,
                    "title": title,
                    "file": str(
                        finding.get("file", "Unknown file")
                    ),
                    "recommendation": recommendation,
                    "resource": str(
                        finding.get("resource", "Not specified")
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

                        st.success("AI analysis completed!")

                        st.markdown("#### 📝 Security Explanation")

                        st.markdown(
                            result.get(
                                "ai_explanation",
                                "No explanation returned."
                            )
                        )

                        st.divider()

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
                            "human review. The suggested Terraform "
                            "configuration has not been automatically "
                            "applied or verified."
                        )

                    else:

                        try:
                            error_detail = response.json().get(
                                "detail",
                                response.text
                            )
                        except ValueError:
                            error_detail = response.text

                        st.error(
                            f"AI analysis failed: {error_detail}"
                        )

                except requests.exceptions.Timeout:

                    st.error(
                        "AI request timed out. The local model may "
                        "need more time to respond. Try again."
                    )

                except requests.exceptions.ConnectionError:

                    st.error(
                        "Cannot connect to the backend API. "
                        "Make sure FastAPI and Ollama are running."
                    )

                except requests.exceptions.RequestException as error:

                    st.error(f"AI request failed: {error}")

                except ValueError:

                    st.error(
                        "The backend returned an invalid response."
                    )

else:

    st.success("No security findings detected.")


st.divider()


# ==========================================================
# 13. AI-ASSISTED FIX VERIFICATION
# ==========================================================

st.subheader("🤖 AI-Assisted Fix Verification")

st.write(
    """
    Test a proposed Terraform security fix in an isolated temporary
    copy of your project.

    The verification workflow checks the proposed change using the
    configured custom scanner, Checkov and Terraform validation.

    The original Terraform project is not modified by this operation.
    """
)

with st.form("fix_verification_form"):

    project_directory = st.selectbox(
        "Select Terraform Project",
        [
            "terraform_samples/insecure",
            "terraform_samples/secure",
            "terraform_samples/local_demo"
        ]
    )

    target_file = st.text_input(
        "Target Terraform File",
        value="main.tf"
    )

    trusted_cidr = st.text_input(
        "Replacement CIDR",
        value="203.0.113.10/32",
        help=(
            "This is a documentation-only example CIDR. "
            "Replace it with an approved network range for a real review."
        )
    )
    preview_col, verify_col = st.columns(2)

    with preview_col:
        preview_button = st.form_submit_button(
            "👁️ Preview Fix",
            use_container_width=True
        )

    with verify_col:
        verify_button = st.form_submit_button(
            "🔍 Verify Security Fix",
            use_container_width=True
        )

# ==========================================================
# TERRAFORM REMEDIATION PREVIEW
# ==========================================================

if preview_button:

    payload = {
        "directory": project_directory,
        "target_file": target_file,
        "trusted_cidr": trusted_cidr
    }

    try:

        with st.spinner("Generating safe Terraform remediation preview..."):

            response = requests.post(
                f"{API_URL}/api/v1/preview-fix",
                json=payload,
                timeout=60
            )

        if response.status_code == 200:

            result = response.json()

            st.divider()
            st.subheader("👁️ Terraform Remediation Preview")

            if result.get("success"):

                st.success(
                    "Preview generated successfully. "
                    "Your original Terraform project remains unchanged."
                )

                metric1, metric2, metric3 = st.columns(3)

                metric1.metric(
                    "Preview Status",
                    "READY"
                )

                metric2.metric(
                    "Proposed Changes",
                    result.get("replacements", 0)
                )

                metric3.metric(
                    "Original Modified",
                    str(result.get("original_project_modified"))
                )

                st.markdown("### Proposed Changes")

                for change in result.get("changes", []):

                    st.write(
                        f"**{change.get('type')} — "
                        f"{change.get('resource')}**"
                    )

                    st.code(
                        f"- {change.get('before')}\n"
                        f"+ {change.get('after')}",
                        language="diff"
                    )

                original = result.get("original_content", "")
                proposed = result.get("proposed_content", "")

                diff = difflib.unified_diff(
                    original.splitlines(),
                    proposed.splitlines(),
                    fromfile="Original Terraform",
                    tofile="Proposed Terraform",
                    lineterm=""
                )

                st.markdown("### Complete Terraform Diff")

                st.code(
                    "\n".join(diff),
                    language="diff"
                )

                with st.expander("View Complete Proposed Terraform File"):

                    st.code(
                        proposed,
                        language="hcl"
                    )

                st.info(result.get("message", "Preview completed."))

            else:

                st.warning(
                    result.get("message", "No preview was generated.")
                )

        else:

            st.error(f"Preview failed: {response.text}")

    except requests.exceptions.ConnectionError:

        st.error(
            "Cannot connect to the backend API. "
            "Start FastAPI in another terminal."
        )

    except requests.exceptions.Timeout:

        st.error("Preview request timed out.")

    except requests.exceptions.RequestException as error:

        st.error(f"Preview request failed: {error}")

    except (ValueError, KeyError) as error:

        st.error(f"Invalid preview response: {error}")
if verify_button:

    payload = {
        "directory": project_directory,
        "target_file": target_file,
        "trusted_cidr": trusted_cidr
    }

    try:

        with st.spinner(
            "Running security scans and Terraform validation..."
        ):

            response = requests.post(
                f"{API_URL}/api/v1/verify-fix",
                json=payload,
                timeout=300
            )

        if response.status_code == 200:

            result = response.json()

            st.divider()
            st.subheader("📋 Verification Results")

            if result.get("verified"):

                st.success(
                    "✅ Proposed fix passed the configured verification checks!"
                )

            else:

                st.warning(
                    "⚠️ Proposed fix was not fully verified."
                )

            result_col1, result_col2, result_col3 = st.columns(3)

            result_col1.metric(
                "Verification Status",
                result.get("status", "Unknown")
            )

            result_col2.metric(
                "Original Project Modified",
                str(result.get("original_project_modified", "Unknown"))
            )

            result_col3.metric(
                "Replacement CIDR",
                result.get("replacement_cidr", "Unknown")
            )

            st.write(
                "**Target File:**",
                result.get("target_file", "Unknown")
            )

            checks = result.get("checks", {})

            custom = checks.get("custom_scanner", {})
            checkov = checks.get("checkov", {})
            terraform = checks.get("terraform", {})

            st.markdown("### Verification Checks")

            check_col1, check_col2, check_col3 = st.columns(3)

            with check_col1:

                st.metric(
                    "Custom Scanner",
                    "PASSED" if custom.get("passed") else "FAILED"
                )

                st.caption(
                    "Remaining public findings: "
                    f"{custom.get('remaining_public_findings', 'N/A')}"
                )

            with check_col2:

                st.metric(
                    "Checkov Findings",
                    checkov.get("total_findings", "N/A")
                )

                st.caption(
                    "SSH-related findings: "
                    f"{checkov.get('ssh_related_findings', 'N/A')}"
                )

            with check_col3:

                st.metric(
                    "Terraform Validation",
                    "PASSED" if terraform.get("success") else "FAILED"
                )

                st.caption("Format, init and validate checks")

            st.markdown("### Terraform Validation Details")

            format_result = terraform.get("format", {})
            init_result = terraform.get("init", {})
            validate_result = terraform.get("validate", {})

            validation_col1, validation_col2, validation_col3 = st.columns(3)

            with validation_col1:

                st.write("**Formatting**")

                st.write(
                    "✅ Passed"
                    if format_result.get("success")
                    else "❌ Failed"
                )

            with validation_col2:

                st.write("**Initialization**")

                st.write(
                    "✅ Passed"
                    if init_result.get("success")
                    else "❌ Failed"
                )

            with validation_col3:

                st.write("**Configuration Validation**")

                st.write(
                    "✅ Passed"
                    if validate_result.get("success")
                    else "❌ Failed"
                )

            st.info(
                result.get(
                    "message",
                    "Verification completed."
                )
            )

            with st.expander("View Complete Verification Report"):

                st.json(result)

        else:

            st.error(
                f"Verification failed: {response.text}"
            )

    except requests.exceptions.ConnectionError:

        st.error(
            "Cannot connect to the backend API. "
            "Start FastAPI in another terminal."
        )

    except requests.exceptions.Timeout:

        st.error(
            "Verification timed out. Check the backend terminal."
        )

    except requests.exceptions.RequestException as error:

        st.error(f"Request failed: {error}")

    except (ValueError, KeyError) as error:

        st.error(f"Invalid verification response: {error}")


st.divider()


# ==========================================================
# 14. INFRASTRUCTURE COST & FINOPS ANALYSIS
# ==========================================================

st.divider()

st.subheader("💰 Infrastructure Cost & FinOps Analysis")

st.write(
    "Analyze estimated infrastructure costs, identify FinOps "
    "policy violations, and detect missing resource tags."
)

cost_directory = st.selectbox(
    "Select Terraform project for cost analysis",
    options=[
        "terraform_samples/insecure",
        "terraform_samples/secure"
    ],
    key="cost_project_directory"
)

if st.button("🚀 Run Cost Analysis", type="primary"):

    with st.spinner("Analyzing infrastructure costs and FinOps policies..."):

        try:
            response = requests.post(
                f"{API_URL}/api/v1/cost",
                params={"directory": cost_directory},
                timeout=240
            )

            response.raise_for_status()

            cost_response = response.json()
            cost_data = cost_response["cost_analysis"]

            st.session_state["cost_analysis_result"] = cost_data

        except requests.exceptions.Timeout:
            st.error("Cost analysis timed out. Check the backend terminal.")

        except requests.exceptions.RequestException as error:
            st.error(f"Cost analysis request failed: {error}")

        except (ValueError, KeyError) as error:
            st.error(f"Invalid cost analysis response: {error}")


if "cost_analysis_result" in st.session_state:

    cost_data = st.session_state["cost_analysis_result"]

    cost_summary = cost_data["summary"]

    st.markdown("### 📊 Cost Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Estimated Monthly Cost",
        f"${cost_summary['total_monthly_cost']:,.2f}"
    )

    col2.metric(
        "Total Resources",
        cost_summary["resource_count"]
    )

    col3.metric(
        "Failing FinOps Policies",
        cost_summary["failing_finops_policies"]
    )

    col4.metric(
        "Failing Tagging Policies",
        cost_summary["failing_tagging_policies"]
    )

    st.markdown("### 🧱 Resource-wise Cost Breakdown")

    resource_data = cost_data.get("resources", [])

    if resource_data:

        resource_df = pd.DataFrame(resource_data)

        st.dataframe(
            resource_df[
                [
                    "name",
                    "type",
                    "monthly_cost",
                    "is_free",
                    "is_supported"
                ]
            ],
            width="stretch",
            hide_index=True
        )

    else:
        st.info("No resource cost details were returned.")

    st.markdown("### ⚠️ FinOps Policy Findings")

    finops_findings = cost_data.get("finops_findings", [])

    if finops_findings:

        for finding in finops_findings:

            with st.expander(
                f"⚠️ {finding.get('policy_name', 'FinOps policy')}"
            ):

                st.write(finding.get("message") or "No policy description available.")

                for resource in finding.get("resources", []):
                    st.write(f"• {resource}")

    else:
        st.success("No failing FinOps policies were reported.")

    st.markdown("### 🏷️ Resource Tagging Violations")

    tagging_findings = cost_data.get("tagging_findings", [])

    if tagging_findings:

        for finding in tagging_findings:

            st.warning(
                finding.get("policy_name", "Tagging policy")
            )

            st.caption(
                finding.get("message") or "Tagging policy violation detected."
            )

            for resource in finding.get("resources", []):

                st.markdown(
                    f"**{resource.get('address', 'Unknown resource')}**"
                )

                st.write(
                    "Missing mandatory tags:",
                    ", ".join(resource.get("missing_tags", [])) or "None"
                )

                invalid_tags = resource.get("invalid_tags", [])

                if invalid_tags:
                    st.write(
                        "Invalid tags:",
                        ", ".join(
                            f"{tag.get('key')}: {tag.get('value')}"
                            for tag in invalid_tags
                        )
                    )

                st.caption(
                    f"Location: {resource.get('file', 'Unknown file')}:"
                    f"{resource.get('line', 'Unknown line')}"
                )

                st.divider()

    else:
        st.success("No failing tagging policies were reported.")

    st.info(
        "Cost estimates depend on configured usage assumptions. "
        "A $0 estimate does not guarantee zero real-world infrastructure costs."
    )

# ==========================================================
# 14. SCAN HISTORY
# ==========================================================

st.subheader("🕒 Scan History")

history_display = history.copy()

history_columns = [
    "scan_id",
    "project",
    "total_findings",
    "critical",
    "high",
    "medium",
    "created_at"
]

history_columns = [
    column
    for column in history_columns
    if column in history_display.columns
]

st.dataframe(
    history_display[history_columns],
    width="stretch",
    hide_index=True
)


# ==========================================================
# 15. SCAN REPORT
# ==========================================================

st.divider()

st.subheader("📄 Complete Scan Report")

with st.expander("View Latest Scan JSON Report"):

    st.json(report)


# ==========================================================
# 16. FOOTER
# ==========================================================

st.divider()

st.success(
    "Terraform PR Reviewer dashboard loaded successfully!"
)

st.caption(
    "Terraform PR Reviewer | Infrastructure Security & Risk Analysis"
)

st.caption(
    "Review before deployment. Human approval is required "
    "before any infrastructure changes are applied."
)
