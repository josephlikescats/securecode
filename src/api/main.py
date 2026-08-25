"""FastAPI Main Application

SecureCode AI API server for vulnerability scanning, test generation,
and remediation suggestions.
"""

import logging
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from dotenv import load_dotenv

from src.models.vulnerability_detector import (
    VulnerabilityDetector, 
    VulnerabilityFinding,
    VulnerabilityCategory,
    VulnerabilitySeverity
)
from src.models.test_generator import SecurityTestGenerator
from src.models.remediation_suggester import RemediationSuggester
from src.models.secret_detector import SecretDetector
from src.models.dependency_checker import DependencyChecker
from src.models.attack_fingerprint import AttackFingerprintGenerator
from src.integrations.github_repo_scanner import GitHubRepositoryScanner

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)
MAX_CODE_CHARS = 1_000_000


def finding_to_dict(finding: VulnerabilityFinding) -> dict:
    """Serialize a detector finding consistently across every scan endpoint."""
    return {
        "id": finding.id,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "title": finding.title,
        "description": finding.description,
        "code_snippet": finding.code_snippet,
        "line_number": finding.line_number,
        "cwe_id": finding.cwe_id,
        "confidence": finding.confidence,
        "remediation": finding.remediation,
        "references": finding.references,
        "source": finding.source,
    }


def fingerprints_for_findings(
    findings: list[VulnerabilityFinding],
    code: Optional[str] = None,
    file_path: Optional[str] = None,
    original_code: Optional[str] = None,
    patched_code: Optional[str] = None,
    patch_diff: Optional[str] = None,
) -> list[dict]:
    """Create one deterministic patch-aware verification contract per finding."""
    return [
        attack_fingerprint_generator.generate(
            finding,
            code=code,
            file_path=file_path,
            original_code=original_code,
            patched_code=patched_code,
            patch_diff=patch_diff,
        ).to_dict()
        for finding in findings
    ]


def finding_from_dict(data: dict) -> VulnerabilityFinding:
    """Validate and hydrate an API finding payload for downstream generators."""
    return VulnerabilityFinding(
        id=data.get("id", ""),
        category=VulnerabilityCategory(data.get("category", "injection")),
        severity=VulnerabilitySeverity(data.get("severity", "medium")),
        title=data.get("title", ""),
        description=data.get("description", ""),
        code_snippet=data.get("code_snippet", ""),
        line_number=data.get("line_number", 0),
        cwe_id=data.get("cwe_id"),
        confidence=data.get("confidence", 0.0),
    )


# Initialize models
detector = VulnerabilityDetector()
test_generator = SecurityTestGenerator()
remediation_suggester = RemediationSuggester()
secret_detector = SecretDetector()
dependency_checker = DependencyChecker()
attack_fingerprint_generator = AttackFingerprintGenerator()
repo_scanner = GitHubRepositoryScanner(token=os.getenv("GITHUB_TOKEN"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    logger.info("Starting SecureCode AI API...")
    await detector.load()
    logger.info("Models loaded successfully")
    yield
    logger.info("Shutting down SecureCode AI API...")


# Create FastAPI app
app = FastAPI(
    title="SecureCode AI",
    description="AI-Driven DevSecOps Platform for automated security testing",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Keep browser access explicit. Set CORS_ALLOWED_ORIGINS for deployed clients.
cors_origins = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ================== Request Models ==================

class ScanRequest(BaseModel):
    """Request model for code scanning."""
    code: str = Field(..., min_length=1, max_length=MAX_CODE_CHARS, description="Code to scan for vulnerabilities")
    language: str = Field(default="python", description="Programming language")
    file_path: Optional[str] = Field(None, description="Optional file path")
    original_code: Optional[str] = Field(None, description="Optional pre-patch code for fingerprinting")
    patched_code: Optional[str] = Field(None, description="Optional post-patch code for fingerprinting")
    patch_diff: Optional[str] = Field(None, description="Optional unified diff for fingerprinting")


class BatchScanRequest(BaseModel):
    """Request model for batch scanning."""
    files: list[dict] = Field(..., description="List of files to scan")


class TestGenerationRequest(BaseModel):
    """Request model for test generation."""
    findings: list[dict] = Field(..., description="Vulnerability findings")
    language: str = Field(default="python", description="Programming language")


class RemediationRequest(BaseModel):
    """Request model for remediation suggestions."""
    findings: list[dict] = Field(..., description="Vulnerability findings")


class AttackFingerprintRequest(BaseModel):
    """Request model for reproducible attack verification inputs."""
    findings: list[dict] = Field(..., description="Vulnerability findings")
    original_code: Optional[str] = Field(None, description="Optional pre-patch code")
    patched_code: Optional[str] = Field(None, description="Optional post-patch code")
    patch_diff: Optional[str] = Field(None, description="Optional unified diff")
    file_path: Optional[str] = Field(None, description="Optional source file path")


class ApplyFixRequest(BaseModel):
    """Request model for applying a remediation fix."""
    fix_id: str = Field(..., description="Suggested fix ID to apply")


class GitHubScanRequest(BaseModel):
    """Request model for GitHub repository scanning."""
    owner: str = Field(..., min_length=1, max_length=39, pattern=r"^[A-Za-z0-9-]+$", description="GitHub repository owner")
    repo: str = Field(..., min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$", description="GitHub repository name")


class RepositoryAnalysisRequest(BaseModel):
    """Request model for repository analysis."""
    repo_url: str = Field(..., description="Repository URL")
    branch: str = Field(default="main", description="Branch to scan")


# ================== Response Models ==================

class ScanResponse(BaseModel):
    """Response model for scan results."""
    scan_id: str
    file_path: Optional[str]
    language: str
    findings: list[dict]
    fingerprints: list[dict]
    scan_time_ms: float
    lines_scanned: int
    has_issues: bool


class TestGenerationResponse(BaseModel):
    """Response model for test generation."""
    tests: list[dict]
    count: int


class RemediationResponse(BaseModel):
    """Response model for remediation suggestions."""
    suggestions: list[dict]
    count: int


class AttackFingerprintResponse(BaseModel):
    """Response model for vulnerability-derived attack fingerprints."""
    fingerprints: list[dict]
    count: int


class RepositoryInfoResponse(BaseModel):
    """Response model for repository information."""
    owner: str
    repo: str
    url: str
    language: str
    files_count: int
    total_lines: int
    languages: dict
    sensitive_files: list[str]


class GitHubScanResponse(BaseModel):
    """Response model for GitHub repository scan."""
    owner: str
    repo: str
    url: str
    language: str
    files_count: int
    total_lines: int
    files_scanned: int
    total_findings: int
    scan_time_ms: float
    languages: dict
    sensitive_files: list[str]
    findings_by_severity: dict
    findings_by_file: list[dict]


class HealthResponse(BaseModel):
    """Response model for health check."""
    status: str
    version: str
    timestamp: datetime
    ml_available: bool = False
    ml_enabled: bool = False
    transformers_installed: bool = False
    httpx_installed: bool = False
    detector_loaded: bool = False


# ================== API Endpoints ==================

@app.get("/", tags=["Root"])
async def root():
    """Root endpoint."""
    return {
        "message": "Welcome to SecureCode AI",
        "docs": "/docs",
        "redoc": "/redoc"
    }


@app.get("/health", tags=["Health"], response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    # Do not import optional heavy libraries in a health check.
    import importlib.util

    ml_available = detector.classifier is not None
    transformers_installed = importlib.util.find_spec("transformers") is not None
    httpx_installed = importlib.util.find_spec("httpx") is not None
    detector_loaded = getattr(detector, "_is_loaded", False)

    return HealthResponse(
        status="healthy",
        version="0.1.0",
        timestamp=datetime.now(),
        ml_available=ml_available,
        ml_enabled=detector.ml_enabled,
        transformers_installed=transformers_installed,
        httpx_installed=httpx_installed,
        detector_loaded=detector_loaded
    )


@app.post("/api/v1/scan", tags=["Scanner"], response_model=ScanResponse)
async def scan_code(
    request: ScanRequest,
):
    """Scan code for vulnerabilities.
    
    This endpoint analyzes code for security vulnerabilities using
    pattern-based detection and ML-based analysis.
    """
    import time
    start_time = time.time()
    
    try:
        # Detect vulnerabilities
        findings = await detector.detect(
            code=request.code,
            language=request.language,
            file_path=request.file_path
        )
        
        # Convert findings to dict
        findings_dict = [finding_to_dict(finding) for finding in findings]
        fingerprints = fingerprints_for_findings(
            findings,
            code=request.code,
            file_path=request.file_path,
            original_code=request.original_code,
            patched_code=request.patched_code,
            patch_diff=request.patch_diff,
        )
        
        scan_time_ms = (time.time() - start_time) * 1000
        lines_scanned = len(request.code.splitlines())
        
        return ScanResponse(
            scan_id=str(uuid.uuid4()),
            file_path=request.file_path,
            language=request.language,
            findings=findings_dict,
            fingerprints=fingerprints,
            scan_time_ms=scan_time_ms,
            lines_scanned=lines_scanned,
            has_issues=len(findings) > 0
        )
        
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/scan/batch", tags=["Scanner"], response_model=dict)
async def batch_scan(request: BatchScanRequest):
    """Scan multiple files for vulnerabilities.
    
    This endpoint scans multiple code files in a single request.
    """
    results = []
    
    for file_data in request.files:
        try:
            code = file_data.get("code", "")
            language = file_data.get("language", "python")
            file_path = file_data.get("file_path")
            
            findings = await detector.detect(
                code=code,
                language=language,
                file_path=file_path
            )
            fingerprints = fingerprints_for_findings(findings, code, file_path)
            
            results.append({
                "file_path": file_path,
                "language": language,
                "findings": [finding_to_dict(finding) for finding in findings],
                "fingerprints": fingerprints,
                "has_issues": len(findings) > 0
            })
            
        except Exception as e:
            logger.error(f"Failed to scan file {file_data.get('file_path')}: {e}")
            results.append({
                "file_path": file_data.get("file_path"),
                "error": str(e)
            })
    
    return {
        "results": results,
        "total_files": len(request.files),
        "files_with_issues": sum(1 for r in results if r.get("has_issues", False))
    }


@app.get("/api/v1/scan/{scan_id}", tags=["Scanner"])
async def get_scan(scan_id: str):
    """Get scan results by ID.
    
    This endpoint retrieves previously stored scan results.
    """
    # In production, this would fetch from database
    return {
        "scan_id": scan_id,
        "status": "completed",
        "message": "Scan results would be retrieved from database"
    }


@app.post("/api/v1/tests/generate", tags=["Test Generation"], response_model=TestGenerationResponse)
async def generate_tests(request: TestGenerationRequest):
    """Generate security tests for detected vulnerabilities.
    
    This endpoint generates unit tests targeting detected security vulnerabilities.
    """
    try:
        # Convert dict findings back to VulnerabilityFinding objects
        findings = []
        for f in request.findings:
            finding = finding_from_dict(f)
            findings.append(finding)
        
        # Generate tests
        tests = await test_generator.generate_tests(findings, request.language)
        
        # Convert to dict
        tests_dict = [
            {
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "test_code": t.test_code,
                "vulnerability_id": t.vulnerability_id,
                "language": t.language
            }
            for t in tests
        ]
        
        return TestGenerationResponse(
            tests=tests_dict,
            count=len(tests_dict)
        )
        
    except Exception as e:
        logger.error(f"Test generation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/tests/{test_id}", tags=["Test Generation"])
async def get_test(test_id: str):
    """Get generated test by ID.
    
    This endpoint retrieves a previously generated test.
    """
    return {
        "test_id": test_id,
        "status": "completed",
        "message": "Test would be retrieved from database"
    }


@app.post(
    "/api/v1/attack-fingerprints",
    tags=["Attack Verification"],
    response_model=AttackFingerprintResponse,
)
async def generate_attack_fingerprints(request: AttackFingerprintRequest):
    """Derive reproducible malicious and benign verification inputs from findings.

    The returned inputs are intended for test and repair verification. They are
    generated deterministically and are not executed by the API.
    """
    try:
        fingerprints = []
        for finding_data in request.findings:
            finding = finding_from_dict(finding_data)
            fingerprints.append(attack_fingerprint_generator.generate(
                finding,
                code=request.patched_code or request.original_code,
                file_path=request.file_path,
                original_code=request.original_code,
                patched_code=request.patched_code,
                patch_diff=request.patch_diff,
            ).to_dict())

        return AttackFingerprintResponse(fingerprints=fingerprints, count=len(fingerprints))
    except (TypeError, ValueError) as e:
        raise HTTPException(status_code=422, detail=f"Invalid finding data: {e}")
    except Exception as e:
        logger.error(f"Attack fingerprint generation failed: {e}")
        raise HTTPException(status_code=500, detail="Could not generate attack fingerprints")


@app.post("/api/v1/fix/suggest", tags=["Remediation"], response_model=RemediationResponse)
async def suggest_fixes(request: RemediationRequest):
    """Suggest remediation code for detected vulnerabilities.
    
    This endpoint provides code fixes for detected security issues.
    """
    try:
        # Convert dict findings back to VulnerabilityFinding objects
        findings = []
        for f in request.findings:
            finding = finding_from_dict(f)
            findings.append(finding)
        
        # Generate remediation suggestions
        suggestions = await remediation_suggester.suggest_fixes(findings)
        
        # Convert to dict
        suggestions_dict = [
            {
                "id": s.id,
                "vulnerability_id": s.vulnerability_id,
                "title": s.title,
                "description": s.description,
                "original_code": s.original_code,
                "fixed_code": s.fixed_code,
                "explanation": s.explanation,
                "references": s.references,
                "confidence": s.confidence
            }
            for s in suggestions
        ]
        
        return RemediationResponse(
            suggestions=suggestions_dict,
            count=len(suggestions_dict)
        )
        
    except Exception as e:
        logger.error(f"Remediation suggestion failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/fix/apply", tags=["Remediation"])
async def apply_fix(request: ApplyFixRequest):
    """Apply a suggested fix.
    
    This endpoint applies a remediation fix to the codebase.
    """
    return {
        "fix_id": request.fix_id,
        "status": "applied",
        "message": "Fix would be applied to the codebase"
    }


@app.get("/api/v1/fix/history", tags=["Remediation"])
async def get_fix_history():
    """Get fix history.
    
    This endpoint retrieves the history of applied fixes.
    """
    return {
        "fixes": [],
        "message": "Fix history would be retrieved from database"
    }


# ================== File Upload Endpoints ==================

@app.post("/api/v1/scan/file", tags=["Scanner"])
async def scan_file(
    file: UploadFile = File(...),
    language: str = "python"
):
    """Scan a file for vulnerabilities.
    
    This endpoint accepts file uploads for vulnerability scanning.
    """
    try:
        # Read file content
        content = await file.read()
        code = content.decode("utf-8")
        
        # Scan the code
        findings = await detector.detect(
            code=code,
            language=language,
            file_path=file.filename
        )
        fingerprints = fingerprints_for_findings(findings, code, file.filename)
        
        return {
            "scan_id": str(uuid.uuid4()),
            "file_name": file.filename,
            "language": language,
            "findings": [finding_to_dict(finding) for finding in findings],
            "fingerprints": fingerprints,
            "has_issues": len(findings) > 0,
            "scan_time_ms": 0,
            "lines_scanned": len(code.splitlines())
        }
        
    except Exception as e:
        logger.error(f"File scan failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/scan/project", tags=["Scanner"])
async def scan_project(
    files: list[UploadFile] = File(...),
    language: str = "python"
):
    """Scan an entire project for vulnerabilities.
    
    This endpoint accepts multiple file uploads for comprehensive project scanning.
    """
    import time
    start_time = time.time()
    
    results = []
    total_findings = 0
    total_lines = 0
    
    for file in files:
        try:
            # Skip non-code files
            if file.filename.endswith(('.md', '.txt', '.json', '.yaml', '.yml', '.toml', '.gitignore')):
                continue
                
            # Read file content
            content = await file.read()
            code = content.decode("utf-8", errors="ignore")
            
            # Detect language from extension
            file_lang = language
            if file.filename.endswith('.py'):
                file_lang = 'python'
            elif file.filename.endswith(('.js', '.jsx')):
                file_lang = 'javascript'
            elif file.filename.endswith(('.ts', '.tsx')):
                file_lang = 'typescript'
            elif file.filename.endswith('.java'):
                file_lang = 'java'
            elif file.filename.endswith('.go'):
                file_lang = 'go'
            elif file.filename.endswith('.rs'):
                file_lang = 'rust'
            
            # Scan the code
            findings = await detector.detect(
                code=code,
                language=file_lang,
                file_path=file.filename
            )
            
            findings_dict = [finding_to_dict(finding) for finding in findings]
            fingerprints = fingerprints_for_findings(findings, code, file.filename)

            results.append({
                "file_name": file.filename,
                "language": file_lang,
                "findings": findings_dict,
                "fingerprints": fingerprints,
                "has_issues": len(findings) > 0,
                "lines_scanned": len(code.splitlines())
            })
            
            total_findings += len(findings)
            total_lines += len(code.splitlines())
            
        except Exception as e:
            logger.error(f"Failed to scan file {file.filename}: {e}")
            results.append({
                "file_name": file.filename,
                "error": str(e)
            })
    
    scan_time_ms = (time.time() - start_time) * 1000
    
    # Aggregate findings by severity
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in results:
        for f in r.get("findings", []):
            sev = f.get("severity", "low")
            if sev in severity_counts:
                severity_counts[sev] += 1
    
    return {
        "scan_id": str(uuid.uuid4()),
        "project_name": "uploaded_project",
        "total_files": len(results),
        "files_with_issues": sum(1 for r in results if r.get("has_issues", False)),
        "total_findings": total_findings,
        "total_lines_scanned": total_lines,
        "scan_time_ms": scan_time_ms,
        "by_severity": severity_counts,
        "results": results
    }


# ================== GitHub Repository Scanning Endpoints ==================

@app.post("/api/v1/scan/github", tags=["GitHub"], response_model=GitHubScanResponse)
async def scan_github_repository(request: GitHubScanRequest):
    """Scan a GitHub repository for vulnerabilities.
    
    Clones the repository, analyzes all code files, and returns vulnerability report.
    """
    import time
    start_time = time.time()
    
    try:
        logger.info(f"Starting GitHub repository scan: {request.owner}/{request.repo}")
        
        # Get repository info and files
        repo_data = await repo_scanner.scan_repository(request.owner, request.repo)
        
        if "error" in repo_data:
            raise HTTPException(status_code=400, detail=repo_data["error"])
        
        files_to_scan = repo_data.get("files", [])
        files_scanned = 0
        total_findings = 0
        findings_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        findings_by_file = []
        
        # Scan each file
        for file_info in files_to_scan:
            try:
                # Detect vulnerabilities
                findings = await detector.detect(
                    code=file_info["content"],
                    language=file_info["language"],
                    file_path=file_info["path"]
                )
                
                # Check for secrets
                secret_findings = await secret_detector.detect_secrets(
                    file_info["content"],
                    file_info["path"]
                )
                
                # Convert to dict format with full metadata
                all_findings = [finding_to_dict(finding) for finding in findings]
                
                # Add secret findings
                all_findings.extend([
                    {
                        "id": f"secret_{i}",
                        "category": "sensitive_data",
                        "severity": s.severity,
                        "title": s.message,
                        "description": s.message,
                        "code_snippet": None,
                        "line_number": s.line_number,
                        "cwe_id": None,
                        "confidence": 1.0,
                        "remediation": None,
                        "references": [],
                        "source": "secret"
                    }
                    for i, s in enumerate(secret_findings)
                ])

                if all_findings:
                    files_scanned += 1
                    total_findings += len(all_findings)
                    
                    # Count by severity
                    for f in all_findings:
                        sev = f.get("severity", "low")
                        if sev in findings_by_severity:
                            findings_by_severity[sev] += 1
                    
                    findings_by_file.append({
                        "path": file_info["path"],
                        "language": file_info["language"],
                        "findings_count": len(all_findings),
                        "findings": all_findings
                    })
                
            except Exception as e:
                logger.warning(f"Failed to scan {file_info['path']}: {e}")
                continue
        
        # Check for dependency vulnerabilities
        for file_info in files_to_scan:
            if file_info["path"] == "requirements.txt":
                dep_vulns = await dependency_checker.check_requirements(file_info["content"])
                for vuln in dep_vulns:
                    total_findings += 1
                    findings_by_severity[vuln.severity] += 1
                    findings_by_file.append({
                        "path": "requirements.txt",
                        "language": "python",
                        "findings_count": 1,
                        "findings": [{
                            "id": vuln.vulnerability_id,
                            "category": "dependency",
                            "severity": vuln.severity,
                            "title": f"{vuln.package} has vulnerability {vuln.vulnerability_id}",
                            "description": getattr(vuln, 'description', 'Dependency vulnerability detected'),
                            "code_snippet": None,
                            "line_number": None,
                            "cwe_id": None,
                            "confidence": 1.0,
                            "remediation": None,
                            "references": [],
                            "source": "dependency"
                        }]
                    })
            elif file_info["path"] == "package.json":
                dep_vulns = await dependency_checker.check_package_json(file_info["content"])
                for vuln in dep_vulns:
                    total_findings += 1
                    findings_by_severity[vuln.severity] += 1
                    findings_by_file.append({
                        "path": "package.json",
                        "language": "javascript",
                        "findings_count": 1,
                        "findings": [{
                            "id": vuln.vulnerability_id,
                            "category": "dependency",
                            "severity": vuln.severity,
                            "title": f"{vuln.package} has vulnerability {vuln.vulnerability_id}",
                            "description": getattr(vuln, 'description', 'Dependency vulnerability detected'),
                            "code_snippet": None,
                            "line_number": None,
                            "cwe_id": None,
                            "confidence": 1.0,
                            "remediation": None,
                            "references": [],
                            "source": "dependency"
                        }]
                    })
        
        scan_time_ms = (time.time() - start_time) * 1000
        
        # Clean up repository
        if "repo_path" in repo_data:
            await repo_scanner.cleanup_repository(repo_data["repo_path"])
        
        logger.info(f"Completed GitHub scan: {request.owner}/{request.repo} - Found {total_findings} issues")
        
        return GitHubScanResponse(
            owner=request.owner,
            repo=request.repo,
            url=repo_data.get("url", f"https://github.com/{request.owner}/{request.repo}"),
            language=repo_data.get("language", "Unknown"),
            files_count=repo_data.get("files_count", 0),
            total_lines=repo_data.get("total_lines", 0),
            files_scanned=len(files_to_scan),
            total_findings=total_findings,
            scan_time_ms=scan_time_ms,
            languages=repo_data.get("languages", {}),
            sensitive_files=repo_data.get("sensitive_files", []),
            findings_by_severity=findings_by_severity,
            findings_by_file=findings_by_file
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error scanning GitHub repository: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/scan/github/info", tags=["GitHub"])
async def analyze_github_repository(request: GitHubScanRequest):
    """Get information about a GitHub repository without scanning.
    
    Returns repository metadata and structure information.
    """
    try:
        logger.info(f"Analyzing GitHub repository: {request.owner}/{request.repo}")
        
        repo_data = await repo_scanner.scan_repository(request.owner, request.repo)
        
        if "error" in repo_data:
            raise HTTPException(status_code=400, detail=repo_data["error"])
        
        # Clean up repository
        if "repo_path" in repo_data:
            await repo_scanner.cleanup_repository(repo_data["repo_path"])
        
        return RepositoryInfoResponse(
            owner=request.owner,
            repo=request.repo,
            url=repo_data.get("url", ""),
            language=repo_data.get("language", "Unknown"),
            files_count=repo_data.get("files_count", 0),
            total_lines=repo_data.get("total_lines", 0),
            languages=repo_data.get("languages", {}),
            sensitive_files=repo_data.get("sensitive_files", [])
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error analyzing GitHub repository: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ================== Statistics Endpoints ==================

@app.get("/api/v1/stats", tags=["Statistics"])
async def get_stats():
    """Get platform statistics.
    
    This endpoint provides overall platform statistics.
    """
    return {
        "total_scans": 0,
        "vulnerabilities_found": 0,
        "tests_generated": 0,
        "fixes_applied": 0,
        "by_severity": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        },
        "by_category": {
            "injection": 0,
            "xss": 0,
            "broken_auth": 0,
            "sensitive_data": 0
        }
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
