
from fastapi import FastAPI
from datetime import datetime
from fastapi import HTTPException
from pathlib import Path
from backend.scanner.fix_verifier import (
    verify_public_ssh_fix,
    preview_public_ssh_fix
)
from backend.reports.database import save_scan_report, get_scan_history
from backend.scanner.combined_scanner import run_all_scans
from pydantic import BaseModel
from backend.ai.finding_explainer import explain_finding
from backend.cost.infracost_analyzer import run_infracost_scan
app = FastAPI(
    title="Terraform PR Reviewer",
    description="AI-powered Terraform security and infrastructure review platform",
    version="1.0.0"
)
class FindingRequest(BaseModel):
    severity: str
    title: str
    file: str = "Unknown file"
    recommendation: str = "No recommendation provided."
    resource: str = "Not specified"
class FixVerificationRequest(BaseModel):
    directory: str
    target_file: str
    trusted_cidr: str

@app.get("/")
def home():
    return {
        "project": "Terraform PR Reviewer",
        "message": "Infrastructure review platform is running!",
        "status": "active"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "backend-api",
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/v1")
def api_info():
    return {
        "name": "Terraform PR Reviewer API",
        "version": "1.0.0",
        "available_endpoints": [
            "/",
            "/health",
            "/api/v1",
            "/docs"
        ]
    }
@app.post("/api/v1/scan")
def scan_project(directory: str):

    project_path = Path(directory).resolve()
    allowed_root = Path("terraform_samples").resolve()

    # Only allow scanning inside our sample directory for now
    if not project_path.is_relative_to(allowed_root):
        raise HTTPException(
            status_code=403,
            detail="Scanning outside the approved sample directory is not allowed."
        )

    if not project_path.is_dir():
        raise HTTPException(
            status_code=404,
            detail="Terraform project directory not found."
        )

    if not list(project_path.rglob("*.tf")):
        raise HTTPException(
            status_code=400,
            detail="No Terraform files found."
        )

    try:
        report = run_all_scans(str(project_path))
        return save_scan_report(report)
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Scanning failed: {str(error)}"
        )
@app.get("/api/v1/history")
def scan_history():
    return get_scan_history()
@app.post("/api/v1/explain")
def explain_security_finding(request: FindingRequest):

    try:
        finding = request.model_dump()

        result = explain_finding(finding)

        if not result["success"]:
            raise HTTPException(
                status_code=503,
                detail=result["ai_explanation"]
            )

        return result

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"AI explanation failed: {str(error)}"
        )
@app.post("/api/v1/verify-fix")
def verify_fix(request: FixVerificationRequest):

    project_path = Path(request.directory).resolve()
    allowed_root = Path("terraform_samples").resolve()

    # Restrict verification to approved sample projects
    if not project_path.is_relative_to(allowed_root):
        raise HTTPException(
            status_code=403,
            detail="Verification outside the approved sample directory is not allowed."
        )

    if not project_path.is_dir():
        raise HTTPException(
            status_code=404,
            detail="Terraform project directory not found."
        )

    try:
        result = verify_public_ssh_fix(
            directory=str(project_path),
            target_file=request.target_file,
            trusted_cidr=request.trusted_cidr
        )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Fix verification failed: {str(error)}"
        )

@app.post("/api/v1/preview-fix")
def preview_fix(request: FixVerificationRequest):

    project_path = Path(request.directory).resolve()
    allowed_root = Path("terraform_samples").resolve()

    if not project_path.is_relative_to(allowed_root):
        raise HTTPException(
            status_code=403,
            detail="Preview outside the approved sample directory is not allowed."
        )

    if not project_path.is_dir():
        raise HTTPException(
            status_code=404,
            detail="Terraform project directory not found."
        )

    try:
        result = preview_public_ssh_fix(
            directory=str(project_path),
            target_file=request.target_file,
            trusted_cidr=request.trusted_cidr
        )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Fix preview failed: {str(error)}"
        )
@app.post("/api/v1/cost")
def analyze_infrastructure_cost(directory: str):

    try:
        result = run_infracost_scan(directory)

        return {
            "project_directory": directory,
            "cost_analysis": result
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except TimeoutError:
        raise HTTPException(
            status_code=504,
            detail="Infracost scan timed out."
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Cost analysis failed: {str(error)}"
        )