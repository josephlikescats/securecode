"""Scan dispatch and the bridge to the shipped fingerprint contract.

Two jobs:

1. Route a file to the right language analyzer and walk a repository.
2. Adapt a :class:`TaintFinding` into the legacy ``VulnerabilityFinding`` that
   the shipped ``AttackFingerprintGenerator`` consumes.

(2) exists because the study must measure the *shipped* identifier, not a
reimplementation of it (BRIEF task 1). The adapter is deliberately lossy in
one direction only: it hands the shipped generator everything it asks for and
nothing it cannot read. What it cannot read is itself the finding -- see
``CONTRACT_GAPS``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable, Optional

from src.analysis.ir import ScanOutcome, Severity, TaintFinding
from src.analysis.languages.js_adapter import scan_js
from src.analysis.languages.python_adapter import scan_python

EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "tsx",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
}

SKIP_DIRS = frozenset(
    {
        ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
        ".next", ".nuxt", "coverage", ".tox", ".mypy_cache", ".pytest_cache",
        "vendor", "site-packages", ".dist", ".vercel", "migrations",
    }
)

MAX_FILE_BYTES = 1_500_000


# Fields the paper's contract describes that the shipped code does not carry,
# and vice versa. Reported in the paper rather than silently reconciled.
CONTRACT_GAPS = {
    "described_but_absent": [
        (
            "distinct source and sink locations",
            "AttackFingerprintGenerator._data_flow assigns source and sink the "
            "same {file, line} pair derived from finding.line_number; the "
            "finding dataclass has no source field at all.",
        ),
        (
            "data-flow path",
            "data_flow_path is three f-strings templated from the finding "
            "title and snippet; no propagation is analysed.",
        ),
        (
            "semantic invariant per finding",
            "security_invariant is selected from a per-category lookup table, "
            "so every finding of a category shares one invariant string.",
        ),
    ],
    "present_but_undescribed": [
        (
            "finding_id inside the hashed payload",
            "finding.id is f'{rule}_{line}', so the sink line number enters "
            "the digest a second time, independently of source_location.",
        ),
        (
            "snippet-text sensitivity",
            "sink_location['description'] carries the raw snippet, so the "
            "digest changes whenever the sink line's text changes -- "
            "including under a genuine fix.",
        ),
        (
            "first-duplicate line snapping",
            "_data_flow rewrites the sink line to the first line in the file "
            "whose stripped text equals the snippet, so an identical line "
            "added earlier relocates the recorded sink.",
        ),
        (
            "classifier score in the identifier",
            "ML findings use id=f'ml_{label}_{int(score*100)}_{chunk}', "
            "making the identifier a function of model confidence.",
        ),
    ],
}


# Extension to language. A file whose extension is not here is skipped
# entirely rather than guessed at, so an unknown file type can never be
# reported as "scanned and clean".
def language_for(path: str) -> Optional[str]:
    return EXTENSIONS.get(os.path.splitext(path)[1].lower())


# The dispatch point for the whole analyser: one function, one decision.
# Adding a language means adding a branch here plus a front end and a rule
# set -- not touching the taint algorithm, which is language-neutral.
def scan_source(source: str, path: str, language: Optional[str] = None) -> ScanOutcome:
    language = language or language_for(path)
    if language == "python":
        return scan_python(source, path)
    if language in ("javascript", "typescript", "tsx"):
        return scan_js(source, path, language)
    return ScanOutcome(
        file=path, language=language or "unknown", findings=[], parse_ok=False,
        error=f"unsupported language for {path}",
    )


# Reads a file from disk and hands it to scan_source. Every failure mode --
# oversized, unreadable, undecodable -- returns a ScanOutcome carrying the
# reason instead of raising, so one bad file cannot abort a repository scan.
def scan_file(path: str, root: Optional[str] = None) -> ScanOutcome:
    relative = os.path.relpath(path, root).replace("\\", "/") if root else path
    language = language_for(path)
    if language is None:
        return ScanOutcome(
            file=relative, language="unknown", findings=[], parse_ok=False,
            error="unsupported extension",
        )
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            return ScanOutcome(
                file=relative, language=language, findings=[], parse_ok=False,
                error=f"skipped: {size} bytes exceeds limit",
            )
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            source = handle.read()
    except OSError as exc:
        return ScanOutcome(
            file=relative, language=language, findings=[], parse_ok=False,
            error=f"read failed: {exc}",
        )
    return scan_source(source, relative, language)


# Walks a tree, skipping vendored and generated directories. Scanning
# node_modules would bury real findings under third-party noise.
def iter_source_files(root: str) -> Iterable[str]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            if language_for(name):
                yield os.path.join(dirpath, name)


@dataclass
class RepoScan:
    root: str
    outcomes: list[ScanOutcome]

    @property
    def findings(self) -> list[TaintFinding]:
        return [f for o in self.outcomes for f in o.findings if f.is_reported]

    @property
    def suppressed(self) -> list[TaintFinding]:
        return [f for o in self.outcomes for f in o.findings if not f.is_reported]

    @property
    def errors(self) -> list[ScanOutcome]:
        return [o for o in self.outcomes if o.error]

    def summary(self) -> dict:
        return {
            "root": self.root,
            "files": len(self.outcomes),
            "files_with_errors": len(self.errors),
            "functions": sum(o.functions_seen for o in self.outcomes),
            "lines": sum(o.lines for o in self.outcomes),
            "findings": len(self.findings),
            "suppressed": len(self.suppressed),
            "by_cwe": _count(f.cwe for f in self.findings),
            "by_language": _count(f.language for f in self.findings),
        }


def _count(values: Iterable[str]) -> dict:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items()))


def scan_repository(root: str) -> RepoScan:
    outcomes = [scan_file(path, root) for path in sorted(iter_source_files(root))]
    return RepoScan(root=root, outcomes=outcomes)


# --------------------------------------------------------------------------
# Bridge to the shipped contract
# --------------------------------------------------------------------------

_SEVERITY_MAP = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
}

_CATEGORY_MAP = {
    "injection": "injection",
    "xss": "xss",
    "deserialization": "deserialization",
    "path_traversal": "broken_access",
    "ssrf": "injection",
    "open_redirect": "broken_access",
    "secrets": "sensitive_data",
}


# The bridge to the research subject. Converts an analysed TaintFinding into
# the older dataclass that AttackFingerprintGenerator consumes, so the study
# measures the SHIPPED identifier rather than a reimplementation of it.
def to_legacy_finding(finding: TaintFinding, snippet: str):
    """Build the ``VulnerabilityFinding`` the shipped generator expects.

    ``id`` reproduces the shipped naming scheme (``{rule}_{line}``) so the
    measured identifier is the one the deployed system would produce, line
    number included. Changing that would measure a scheme nobody ships.
    """
    from src.models.vulnerability_detector import (
        VulnerabilityCategory,
        VulnerabilityFinding,
        VulnerabilitySeverity,
    )

    category_name = _CATEGORY_MAP.get(finding.category, "security_misconfig")
    return VulnerabilityFinding(
        id=f"{finding.rule_id}_{finding.sink.line}",
        category=VulnerabilityCategory(category_name),
        severity=VulnerabilitySeverity(_SEVERITY_MAP[finding.severity]),
        title=finding.title,
        description=finding.invariant,
        code_snippet=snippet,
        line_number=finding.sink.line,
        cwe_id=finding.cwe,
        confidence=finding.confidence,
        source="taint",
    )
