# Terraform PR Reviewer
### AI-Powered Infrastructure Security, Risk Analysis & Cost Review

Terraform PR Reviewer is a DevSecOps platform that analyzes Terraform infrastructure code, identifies security risks, applies company policy checks, prioritizes findings, generates local AI explanations, and provides infrastructure cost insights.

## Features

- Terraform security scanning using custom checks and Checkov.
- Company policy checks.
- Finding deduplication across scanners.
- Risk scoring and prioritization.
- Deterministic security explanations.
- Local AI explanations using Ollama and Qwen 2.5.
- Remediation preview and fix verification.
- Infrastructure cost estimation using Infracost.
- FastAPI REST backend.
- Interactive Streamlit dashboard.
- SQLite scan history.
- GitHub Actions pull-request security reviews.
- Automated pytest test suite.

## Architecture

```mermaid
flowchart TD
 A[GitHub Pull Request] --> B[GitHub Actions]
 B --> C[Terraform PR Reviewer]
 C --> D[Custom Scanner]
 C --> E[Checkov Scanner]
 C --> F[Terraform Validation]
 D --> G[Company Policy Checks]
 E --> G
 F --> G
 G --> H[Finding Deduplication]
 H --> I[Risk Scoring]
 I --> J[Deterministic Explanations]
 I --> K[Ollama Local AI]
 I --> L[Infracost Analysis]
 J --> M[FastAPI Backend]
 K --> M
 L --> M
 M --> N[Streamlit Dashboard]
 M --> O[Reports and Scan History]
 B --> P[Pull Request Comment]


Technology Stack
Component	Technology
Language	Python
Backend	FastAPI
Dashboard	Streamlit
Infrastructure	Terraform
Security scanning	Checkov and custom scanner
AI	Ollama, Qwen 2.5
Cost analysis	Infracost
CI/CD	GitHub Actions
Database	SQLite
Testing	Pytest
Version control	Git and GitHub
Project Structure
terraform-pr-reviewer/
├── .github/
│   └── workflows/
├── backend/
│   ├── ai/
│   ├── api/
│   ├── cost/
│   ├── policies/
│   ├── reports/
│   └── scanner/
├── dashboard/
├── terraform_samples/
├── tests/
├── requirements.txt
└── README.md


Prerequisites
- Python 3.12 or later.
- Terraform CLI.
- Git.
- Checkov.
- Ollama for local AI explanations.
- Infracost CLI for cost estimation.
Installation
Clone the repository:
git clone https://github.com/ke8thi/terraform-pr-reviewer.git
cd terraform-pr-reviewer


Create a virtual environment:
python -m venv .venv
source .venv/bin/activate


Install dependencies:
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install checkov


Install Terraform, Ollama, and Infracost separately using their official installation instructions.

Download the local AI model:
ollama pull qwen2.5:3b


Ensure Ollama is running before requesting AI explanations.
Running the Application
Start the FastAPI backend:
python -m uvicorn backend.api.main:app --reload


API URL: http://127.0.0.1:8000

Swagger documentation: http://127.0.0.1:8000/docs

Start the dashboard in another terminal:
python -m streamlit run dashboard/app.py


Dashboard URL: http://localhost:8501
REST API Endpoints
Method	Endpoint	Purpose
GET	/	Application information
GET	/health	Health check
GET	/api/v1	API information
POST	/api/v1/scan	Scan Terraform project
GET	/api/v1/history	Retrieve scan history
POST	/api/v1/explain	Explain a security finding
POST	/api/v1/verify-fix	Verify remediation
POST	/api/v1/preview-fix	Preview a proposed fix
POST	/api/v1/cost	Analyze infrastructure cost
GitHub Actions Integration
The workflow in .github/workflows/terraform-pr-review.yml:
1. Triggers when relevant Terraform files change in a pull request.
2. Checks out the repository.
3. Sets up Python and installs dependencies.
4. Runs the Terraform security review.
5. Generates a Markdown report.
6. Publishes or updates a pull-request comment.
7. Uploads review reports as workflow artifacts.
The review step is configured to fail when high-severity findings are detected.
Demonstration Workflow
1. Start Ollama and the FastAPI backend.
2. Launch the Streamlit dashboard.
3. Select an insecure Terraform sample.
4. Run the security scan.
5. Review custom scanner, Checkov, and policy findings.
6. Inspect deduplicated findings and risk scores.
7. View deterministic and AI-generated explanations.
8. Preview a remediation and verify the fix.
9. Review infrastructure cost estimates.
10. Demonstrate the GitHub pull-request workflow.
Testing
Run the automated test suite:
pytest -q


Latest local verification before this release: 49 tests passed.
Limitations and Security Notes
- AI explanations are supplementary and require human review.
- AI response validation uses basic safety and pattern checks; it does not guarantee factual correctness.
- Custom Terraform parsing and policy checks are prototype implementations, not complete replacements for a full HCL parser or enterprise policy engine.
- Infracost estimates depend on resource configuration and usage assumptions.
- Terraform plan execution may be skipped when AWS credentials are unavailable.
- Local static scanning does not require cloud deployment.
- Local Ollama explanations are not part of the hosted GitHub Actions workflow.
- Review remediation suggestions before applying changes.
- Never run terraform apply against untrusted pull-request code.
- Never commit credentials, API keys, private keys, or Terraform state files.
Future Enhancements
- Full HCL parsing and deeper semantic analysis.
- More comprehensive policy-as-code support.
- Improved AI explanation grounding.
- Additional cloud security rules.
- Enhanced remediation automation.
- Production-grade authentication and deployment.
Repository
https://github.com/ke8thi/terraform-pr-reviewer
