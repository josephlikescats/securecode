
import logging
import os
import uuid
from contextlib import asynccontextmanager
from collections import OrderedDict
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
from src.analysis import remediate
from src.api.history import ScanHistory
from src.models.dependency_checker import DependencyChecker
from src.models.attack_fingerprint import AttackFingerprintGenerator
from src.integrations.github_repo_scanner import GitHubRepositoryScanner
from src.analysis.engine import EXTENSIONS, language_for, scan_source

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
        # Analysed data flow. Absent on findings hydrated from an API payload.
        "rule_id": finding.rule_id,
        "source_line": finding.source_line,
        "source_symbol": finding.source_symbol,
        "sink_line": finding.sink_line,
        "sink_callee": finding.sink_callee,
        "sink_arg_index": finding.sink_arg_index,
        "flow": [step.to_dict() for step in finding.flow],
        "function_name": finding.function_name,
        "offset_in_function": finding.offset_in_function,
        "function_body_hash": finding.function_body_hash,
        "sanitizers_seen": finding.sanitizers_seen,
        "file_path": finding.file_path,
        "invariant": finding.invariant,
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


# Scan history is durable; see src/api/history.py. It was an in-process dict,
# which meant every restart silently emptied the dashboard and reset /stats to
# zero -- indistinguishable, to a viewer, from having run no scans at all.
scan_history = ScanHistory()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    logger.info("Starting SecureCode AI API...")
    await detector.load()
    logger.info("Models loaded successfully")
    yield
    logger.info("Shutting down SecureCode AI API...")


# Create FastAPI app
# The HTTP surface. Everything here is a thin wrapper: the analysis lives in
# src/analysis and the decision logic in src/cli, so the API and the command
# line can never disagree about what a finding is or whether it gates.
app = FastAPI(
    title="SecureCode AI",
    description="AI-Driven DevSecOps Platform for automated security testing",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Keep browser access explicit. Set CORS_ALLOWED_ORIGINS for deployed clients.
#
# The default covers the ports this project's own frontend actually uses:
# Vite serves the dev server on 5173 and `vite preview` on 4173. The previous
# default listed only port 3000, so a fresh clone started with the documented
# commands produced a dashboard where every request failed CORS -- which looks
# like a broken backend rather than a configuration gap.
DEFAULT_CORS_ORIGINS = ",".join(
    f"http://{host}:{port}"
    for port in (5173, 4173, 3000)
    for host in ("localhost", "127.0.0.1")
)
# Browser access is explicit rather than wildcarded. A scanner accepts source
# code by POST, so an open CORS policy would let any page a developer visits
# read code out of their editor through this endpoint.
cors_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOWED_ORIGINS", DEFAULT_CORS_ORIGINS).split(",")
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
    file_path: Optional[str] = Field(
        default=None,
        description=(
            "Path of the scanned file, relative to the repository root. "
            "Without it the generated tests are skipped scaffolds, because a "
            "closure test has no file to re-scan."
        ),
    )


class RemediationRequest(BaseModel):
    """Request model for remediation suggestions.

    ``code`` is required for a concrete fix: a remediation that does not read
    the file can only emit a template, which is what this endpoint used to do.
    """
    findings: list[dict] = Field(default_factory=list, description="Findings to fix")
    code: Optional[str] = Field(None, description="The source the findings came from")
    language: Optional[str] = Field(None, description="python | javascript | typescript | tsx")
    file_path: Optional[str] = Field("input", description="Path used in the diff header")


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
    functions_analyzed: int = 0
    parse_ok: bool = True
    error: Optional[str] = None
    suppressed: int = 0
    scanned_at: Optional[datetime] = None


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
    #: One entry per dependency manifest found. Each carries a ``status``
    #: that distinguishes "checked, nothing found" from "could not check",
    #: which an empty finding list alone cannot express.
    dependencies: list[dict] = []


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
    engine: str = ""
    languages: list[str] = Field(default_factory=list)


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
# Liveness plus capability. The dashboard reads `engine` and `languages` from
# here to show what is actually loaded, rather than asserting it in the UI and
# drifting when the backend changes.
async def health_check():
    """Health check endpoint."""
    # Do not import optional heavy libraries in a health check.
    import importlib.util

    ml_available = False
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
        detector_loaded=detector_loaded,
        engine=detector.engine,
        languages=sorted(set(EXTENSIONS.values())),
    )


@app.post("/api/v1/scan", tags=["Scanner"], response_model=ScanResponse)
# The primary endpoint: one file in, findings plus fingerprints out.
#
# Returns `parse_ok` and `error` alongside the findings so a caller can tell
# "nothing dangerous here" from "this did not parse". Collapsing those two
# into an empty list is the single easiest way for a security tool to lie.
async def scan_code(
    request: ScanRequest,
):
    """Scan code for vulnerabilities.

    Detection is taint analysis over the parse tree: each finding carries the
    source where untrusted input entered, the sink it reached, and the steps
    between them.
    """
    try:
        result = await detector.scan(
            code=request.code,
            language=request.language,
            file_path=request.file_path,
        )

        findings_dict = [finding_to_dict(finding) for finding in result.findings]
        fingerprints = fingerprints_for_findings(
            result.findings,
            code=request.code,
            file_path=request.file_path,
            original_code=request.original_code,
            patched_code=request.patched_code,
            patch_diff=request.patch_diff,
        )

        response = ScanResponse(
            scan_id=result.scan_id,
            file_path=result.file_path,
            language=result.language,
            findings=findings_dict,
            fingerprints=fingerprints,
            scan_time_ms=result.scan_time_ms,
            lines_scanned=result.lines_scanned,
            has_issues=result.has_issues,
            functions_analyzed=result.functions_analyzed,
            parse_ok=result.parse_ok,
            error=result.error,
            suppressed=result.suppressed,
            scanned_at=datetime.now(),
        )
        scan_history.record(response.model_dump(mode="json"))
        return response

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
    """Retrieve a completed scan recorded by this process."""
    scan = scan_history.get(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "Unknown scan id. History is process-local and is cleared "
                "when the API restarts."
            ),
        )
    return scan


@app.get("/api/v1/history", tags=["Scanner"])
async def get_history(limit: int = 20):
    """Most recent scans, newest first, trimmed for dashboard use."""
    limit = max(1, min(limit, 100))
    return {
        "scans": [
            {
                "scan_id": scan.get("scan_id"),
                "file_path": scan.get("file_path"),
                "language": scan.get("language"),
                "findings": len(scan.get("findings", [])),
                "lines_scanned": scan.get("lines_scanned"),
                "scan_time_ms": scan.get("scan_time_ms"),
                "has_issues": scan.get("has_issues"),
                "scanned_at": scan.get("scanned_at"),
                "by_severity": _severity_counts(scan.get("findings", [])),
            }
            for scan in scan_history.recent(limit)
        ]
    }


def _severity_counts(findings: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for finding in findings:
        level = finding.get("severity", "unknown")
        counts[level] = counts.get(level, 0) + 1
    return counts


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
        tests = await test_generator.generate_tests(
            findings, request.language, file_path=request.file_path
        )
        
        # Convert to dict
        tests_dict = [
            {
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "test_code": t.test_code,
                "vulnerability_id": t.vulnerability_id,
                "language": t.language,
                # A scaffold is not coverage. Callers need to tell the two
                # apart, so the generator's own verdict is passed through.
                "runnable": t.runnable,
                "kind": t.kind,
                "skip_reason": t.skip_reason,
                "generator_error": t.error_message,
            }
            for t in tests
        ]
        
        scan_history.increment("tests_generated")
        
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


def _infer_language(code: str) -> Optional[str]:
    """Determine the language by parsing, when the caller gave no hint.

    Structural rather than a guess: Python is accepted only if the standard
    parser accepts it, and JavaScript only if the analyser's own front end
    produces a usable tree. A file that is neither returns None, and the
    caller is asked rather than assumed at.
    """
    try:
        import ast as _ast

        _ast.parse(code)
        return "python"
    except SyntaxError:
        pass
    for candidate in ("typescript", "javascript"):
        try:
            outcome = scan_source(code, f"input.{candidate[:2]}", candidate)
            if outcome.parse_ok:
                return candidate
        except Exception:
            continue
    return None


@app.post("/api/v1/fix/suggest", tags=["Remediation"])
# Remediation advice for findings the caller already has. Deliberately a
# separate call from scanning: a suggestion is slower to produce and is not
# needed to decide whether a build passes.
async def suggest_fixes(request: RemediationRequest):
    """Generate a concrete fix for each finding in the supplied source.

    Fixes are produced by rewriting the expression the analyser flagged, using
    the identifiers that are actually in the file. Every suggestion declares
    its ``kind``:

    * ``rewrite``  - a complete edit, with a unified diff that applies.
    * ``guarded``  - a validating guard, where rewriting the sink would have
      to guess the application's intent.
    * ``advisory`` - no safe automatic edit; names the expression and the
      invariant rather than offering generic advice.

    Nothing here is applied. ``applied`` is always false.
    """
    if not request.code:
        raise HTTPException(
            status_code=422,
            detail=(
                "code is required. A fix is generated from the source it "
                "applies to; without it only a template could be returned, "
                "which is not a fix."
            ),
        )
    language = request.language or language_for(request.file_path or "input")
    if not language:
        language = _infer_language(request.code)
    if not language:
        raise HTTPException(
            status_code=422,
            detail=(
                "language could not be determined. Pass `language`, or a "
                "`file_path` with a recognised extension."
            ),
        )

    try:
        outcome = scan_source(request.code, request.file_path or "input", language)
    except Exception as exc:
        logger.error("remediation scan failed: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))

    wanted = {f.get("id") for f in request.findings if f.get("id")}
    suggestions = []
    for index, finding in enumerate(outcome.findings, 1):
        if not finding.is_reported:
            continue
        identifier = f"{finding.rule_id}_{finding.sink.line}"
        if wanted and identifier not in wanted:
            continue
        fix = remediate.suggest(request.code, request.file_path or "input", finding)
        payload = fix.to_dict()
        payload["vulnerability_id"] = identifier
        payload["cwe_id"] = finding.cwe
        payload["severity"] = finding.severity.value
        payload["line_number"] = finding.sink.line
        suggestions.append(payload)

    return {
        "suggestions": suggestions,
        "count": len(suggestions),
        "by_kind": {
            kind: sum(1 for s in suggestions if s["kind"] == kind)
            for kind in ("rewrite", "guarded", "advisory")
        },
    }


@app.post("/api/v1/fix/apply", tags=["Remediation"], status_code=501)
# Returns 501, on purpose, and this is a design decision rather than an
# unfinished feature.
#
# Writing a generated patch into someone's working tree means a static
# analyser edits code it may have misunderstood. A suggestion is for a human
# to read and accept. The CLI's --repair goes further only because the engine
# verifies the patch first, and even then it writes nothing.
async def apply_fix(request: ApplyFixRequest):
    """Not implemented.

    This previously returned ``{"status": "applied"}`` while writing nothing
    anywhere, which is the worst answer available: a caller recording that a
    fix had been applied would be recording a fiction, and a dashboard
    counting "fixes applied" would count it.

    Writing to a user's working tree is not a thing to fake. Until it is
    implemented the endpoint says so, with the status code that means it.
    """
    raise HTTPException(
        status_code=501,
        detail={
            "fix_id": request.fix_id,
            "status": "not_implemented",
            "message": (
                "Applying fixes is not implemented. Use /api/v1/fix/suggest to "
                "obtain the suggested change and apply it through your own "
                "review process."
            ),
        },
    )


@app.get("/api/v1/fix/history", tags=["Remediation"])
async def get_fix_history():
    """Get fix history.
    
    This endpoint retrieves the history of applied fixes.
    """
    return {
        "fixes": [],
        "status": "not_implemented",
        "message": (
            "No fixes are recorded because applying fixes is not implemented. "
            "An empty list here means the feature does not exist, not that no "
            "fixes have been applied."
        ),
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
# Multi-file upload. Each file is analysed on its own, so a flow whose source
# and sink are in different files is not found here; whole-program analysis is
# a CLI capability because it needs the project on disk, not a set of uploads.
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
# Clone a public repository, analyse it, discard it.
#
# Read-only by design: no token is required, nothing is written back, and the
# clone is removed afterwards. Giving this endpoint write access would mean
# the service holds a credential that can modify other people's repositories.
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
                    file_info["path"],
                    language=file_info["language"],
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
                        "cwe_id": s.cwe_id,
                        "confidence": s.confidence,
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
        
        # Check for dependency vulnerabilities. The report carries a status
        # as well as findings: an unreachable OSV must not be rendered as a
        # clean bill of health, so it is surfaced on the response.
        dependency_reports: list = []
        for file_info in files_to_scan:
            if file_info["path"] == "requirements.txt":
                dep_report = await dependency_checker.check_requirements(file_info["content"])
                dependency_reports.append(("requirements.txt", dep_report))
                dep_vulns = dep_report.vulnerabilities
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
                dep_report = await dependency_checker.check_package_json(file_info["content"])
                dependency_reports.append(("package.json", dep_report))
                dep_vulns = dep_report.vulnerabilities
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
            findings_by_file=findings_by_file,
            dependencies=[
                {"manifest": name, **report.to_dict()}
                for name, report in dependency_reports
            ]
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

def _finding_identity(finding: dict, scan: dict) -> tuple:
    """What makes two findings the same problem rather than two problems.

    Deliberately not the finding id: that is per-scan. Two scans of an
    unchanged file describe one open issue, and listing it twice is how a
    page that re-scans during a demo ends up claiming fourteen findings over
    four distinct defects.

    The line number is part of the key, so the same defect at a new line
    after an edit is a new row -- an edit may have changed it, and silently
    folding the two together would hide that.
    """
    return (
        finding.get("file_path") or scan.get("file_path") or "",
        finding.get("line_number"),
        finding.get("cwe_id") or "",
        finding.get("category") or "",
        finding.get("title") or "",
    )


@app.get("/api/v1/findings", tags=["Scanner"])
async def get_findings(limit: int = 200, scans: int = 50, group: bool = True):
    """Findings across recent scans, newest scan first.

    The dashboard and the findings page both need "what is currently open",
    which is not the same as "what the last scan found". Keying either off a
    single latest scan produced the contradiction this endpoint removes: a
    header reporting three open findings above a panel reporting none,
    because the most recent scan happened to be clean.

    With ``group`` (the default) one open issue is one row, however many
    times it has been scanned. The row keeps the newest scan's copy and
    reports ``occurrences``, ``first_seen`` and ``last_seen``, so the
    repetition is still visible as a number rather than deleted. Pass
    ``group=false`` for the raw per-scan rows.

    Each finding carries the scan it came from, so a row can be traced back
    to its file and timestamp without a second request.
    """
    limit = max(1, min(limit, 1000))
    scans = max(1, min(scans, 200))

    rows: list[dict] = []
    seen_scans: set = set()
    for scan in scan_history.recent(scans):
        for finding in scan.get("findings", []) or []:
            seen_scans.add(scan.get("scan_id"))
            rows.append({
                **finding,
                "scan_id": scan.get("scan_id"),
                "file_path": finding.get("file_path") or scan.get("file_path"),
                "language": scan.get("language"),
                "scanned_at": scan.get("scanned_at"),
                "_identity": _finding_identity(finding, scan),
            })

    occurrences = len(rows)

    if group:
        grouped: dict = {}
        for row in rows:
            key = row["_identity"]
            existing = grouped.get(key)
            if existing is None:
                # rows arrive newest-first, so the first one seen is the one
                # to keep; later ones only extend the history.
                row = dict(row)
                row["occurrences"] = 1
                row["last_seen"] = row.get("scanned_at")
                row["first_seen"] = row.get("scanned_at")
                grouped[key] = row
            else:
                existing["occurrences"] += 1
                existing["first_seen"] = row.get("scanned_at") or existing["first_seen"]
        rows = list(grouped.values())

    for row in rows:
        row.pop("_identity", None)
        row.setdefault("occurrences", 1)

    truncated = len(rows) > limit
    rows = rows[:limit]
    return {
        "findings": rows,
        "truncated": truncated,
        "count": len(rows),
        "occurrences": occurrences,
        "grouped": group,
        "scans_with_findings": len(seen_scans),
    }


@app.get("/api/v1/stats", tags=["Statistics"])
# Aggregates over the scans this process has run. Backed by the in-memory
# history, so the figures are real but reset when the server restarts -- which
# is why the dashboard reads them live rather than caching them.
async def get_stats():
    """Aggregate statistics over the scans this process has run."""
    stats = scan_history.stats()
    stats["engine"] = detector.engine
    stats["tests_generated"] = scan_history.counter("tests_generated")
    stats["fixes_applied"] = scan_history.counter("fixes_applied")
    return stats


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
