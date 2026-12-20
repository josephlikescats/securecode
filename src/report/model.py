"""The report object every writer and the gate read from.

This is deliberately a layer above :class:`~src.analysis.ir.TaintFinding`.
A finding as the engine produces it has no notion of whether it is new, of
whether a baseline covers it, or of what an LLM said about it. Those are
properties of a *scan run*, not of a flow, and keeping them here means the
engine stays a pure function of the source it was given.

Two invariants hold throughout and are tested:

* An annotation never removes a finding. Triage, baselines and suppressions
  all set fields; nothing filters the list. What the gate counts is decided
  in one place (:func:`ScanReport.gating`), so there is exactly one answer to
  "why did the build fail".
* A finding whose source is an unresolved function parameter is real but
  unconfirmed, and is excluded from the gate by default. That default was
  not a guess: on the study corpus the write-path rules alone produced 290
  such findings from one repository's build scripts, every one of them a
  parameter whose caller was outside the file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Optional

from src.analysis.ir import Severity, TaintFinding

#: Ascending, so a threshold is a comparison rather than a lookup table.
SEVERITY_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

#: What a severity means to a pipeline that wants one number. The values are
#: the convention GitHub code scanning reads from
#: ``rule.properties["security-severity"]``, which is why they look like CVSS
#: scores without being derived from one.
SECURITY_SEVERITY = {
    "critical": "9.0",
    "high": "7.0",
    "medium": "5.0",
    "low": "3.0",
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def gate_severity(name: str) -> int:
    """Threshold as a number. ``none`` means nothing fails the build."""
    if name == "none":
        return 99
    try:
        return SEVERITY_ORDER[name]
    except KeyError as exc:  # pragma: no cover - argparse constrains this
        raise ValueError(f"unknown severity {name!r}") from exc


@dataclass
class Finding:
    """One engine finding plus everything this run learned about it."""

    taint: TaintFinding
    file: str
    snippet: str = ""

    # -- run-scoped annotations, all additive ------------------------------
    #: Set when a baseline covers this finding. The build does not fail on
    #: it, and the report says why it did not.
    baseline_match: Optional[str] = None
    #: Set when the diff selection means only part of the tree was scanned.
    in_changed_file: bool = True
    #: Verdict from the LLM triage pass, when one ran. Never deletes the
    #: finding: a model saying "not exploitable" downgrades the gate only
    #: when the operator asked for that with --triage-suppress.
    triage_verdict: Optional[str] = None
    triage_reason: str = ""
    triage_confidence: Optional[float] = None
    #: Provenance of the finding itself: the deterministic engine, or a
    #: model's proposal confirmed against the file. Never pooled in a rate.
    provenance: str = "engine"
    #: A patch proposed by the repair pass and the engine's verdict on it.
    #: Present for rejected proposals too, with the reasons: a model that
    #: could not fix a finding in two attempts is information about the
    #: finding. ``applied`` is always False -- the scanner reports a diff and
    #: never writes to a working tree.
    repair: Optional[dict] = None

    @property
    def severity(self) -> str:
        return self.taint.severity.value

    @property
    def key(self) -> str:
        """Position-free identity, used for baselines and for diffing runs.

        This is the engine's ``stable_key``: rule, callee, argument index,
        enclosing function, source symbol and the chain of tainted symbols.
        It carries no line number and no file path, so a finding keeps its
        identity when the file is reformatted, when code is inserted above
        it, and when the file is renamed.

        It is *not* the identifier the fingerprint study measures, and it is
        not a scope-plus-offset scheme. That is a deliberate choice with two
        reasons, one empirical and one legal. Empirically, the measured
        churn of the shipped contract under non-fixing edits is 81.0% and no
        single-field repair moves it. Legally, a normalised scope offset is
        the subject of a published PCT application by another vendor
        (WO 2026/018186 A1, priority 2024-07-16), so the product does not
        ship one by default. ROADMAP.md section 4 has both arguments; the
        baseline that consumes this key is src/report/baseline.py.

        The known cost: two findings that differ only in position collapse
        to one key -- one tainted variable reaching two sinks of the same
        callee in one function. A baseline entry then covers both. The
        report states when a key covers more than one finding rather than
        hiding it.
        """
        return self.taint.stable_key()

    def to_dict(self) -> dict:
        out = self.taint.to_dict()
        out["file"] = self.file
        out["key"] = self.key
        out["provenance"] = self.provenance
        out["snippet"] = self.snippet
        if self.baseline_match:
            out["baseline_match"] = self.baseline_match
        if self.triage_verdict:
            out["triage"] = {
                "verdict": self.triage_verdict,
                "reason": self.triage_reason,
                "confidence": self.triage_confidence,
            }
        if self.repair:
            out["repair"] = self.repair
        return out


#: Severity ranking for dependency advisories. "unknown" is deliberately
#: absent: an advisory with no determinable severity is not silently treated
#: as low.
_DEPENDENCY_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class ScanReport:
    """Everything one invocation produced, including what it could not do."""

    root: str
    findings: list[Finding] = field(default_factory=list)
    #: Findings the engine suppressed because a sanitizer neutralised the
    #: flow. Reported as a count, never silently dropped: the difference
    #: between "sanitised" and "not found" is the difference between a tool
    #: that understood the code and one that missed it.
    suppressed: int = 0
    files_scanned: int = 0
    files_with_errors: list[tuple[str, str]] = field(default_factory=list)
    lines_scanned: int = 0
    #: Set when --diff-base restricted the scan. A clean result then means
    #: "clean in the changed files", which the report must say out loud.
    diff_base: Optional[str] = None
    duration_seconds: float = 0.0
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    #: Populated when an LLM pass ran. Cost is in USD and is measured from
    #: the responses' own usage figures, not estimated.
    llm: Optional[dict] = None
    #: Non-fatal problems: a missing formatter, a budget that ran out, an
    #: LLM call that failed. The scan still exits on the engine's result.
    warnings: list[str] = field(default_factory=list)
    include_unresolved: bool = False
    tool_version: str = "0.1.0"
    command_line: str = ""
    #: Which arm produced this report: ``engine`` (the default and the only
    #: one that can fail a build), ``hybrid`` (engine plus model annotation)
    #: or ``llm`` (the model as an independent arm, for comparison).
    mode: str = "engine"
    #: Findings whose source and sink are in different files. Reported
    #: because they are the ones a single-file scanner cannot produce at
    #: all, so the count is the clearest measure of what the whole-program
    #: pass is buying.
    cross_file_findings: int = 0
    modules_indexed: int = 0
    #: Known-vulnerable dependencies, when a manifest was found and checked.
    #: A dict rather than the checker's dataclass so that the report module
    #: stays free of a dependency on the checker (and on httpx).
    #:
    #: ``status`` is the field that must never be ignored: ``unavailable``
    #: means the advisory database could not be reached, so an empty
    #: vulnerability list says nothing was *known*, not that nothing was
    #: found. That distinction is the same one the parser check enforces.
    dependencies: Optional[dict] = None

    def vulnerable_dependencies(self) -> list[dict]:
        """Advisories affecting a pinned dependency, or an empty list.

        Separate from :attr:`findings` on purpose. A dependency advisory is
        not a flow in this repository's code -- it has no source, no sink and
        no line to open -- so folding it into the taint findings would break
        every consumer that assumes those fields exist.
        """
        if not self.dependencies:
            return []
        return list(self.dependencies.get("vulnerabilities") or [])

    def gating_dependencies(self, threshold: str) -> list[dict]:
        """Dependency advisories at or above `threshold`.

        Lives here, beside :meth:`gating`, so the gate and the renderer
        cannot disagree about why a build failed.

        An advisory whose severity could not be determined gates only at
        `low`, the setting that means "tell me everything". Ranking unknown
        as critical would let a missing CVSS vector fail builds; ranking it
        as nothing would hide real advisories.
        """
        wanted = _DEPENDENCY_SEVERITY_RANK.get(threshold, 1)
        gating: list[dict] = []
        for vuln in self.vulnerable_dependencies():
            rank = _DEPENDENCY_SEVERITY_RANK.get(
                str(vuln.get("severity", "unknown")).lower()
            )
            if rank is None:
                if wanted <= 1:
                    gating.append(vuln)
                continue
            if rank >= wanted:
                gating.append(vuln)
        return gating

    def dependency_check_failed(self) -> bool:
        """True when a manifest was found but could not be checked.

        Reported rather than passed over: "no vulnerable dependencies" and
        "could not ask" are different claims, and only one of them is good
        news.
        """
        if not self.dependencies:
            return False
        return self.dependencies.get("status") == "unavailable"

    def unavailable_parsers(self) -> list[str]:
        """Files skipped because no parser for their language was installed.

        This is deliberately narrower than ``files_with_errors``, which also
        holds genuine syntax errors. The two are different kinds of problem
        and only one of them is ours:

        * a malformed source file is the scanned project's defect -- the rest
          of the scan is still a real scan, and the file is reported as not
          analysed;
        * a missing parser means that for one whole language nothing was
          examined at all. "No findings" then describes our installation,
          not the code.

        Design rule 2 says a scan that could not be performed must never
        look like a scan that passed. Without this distinction it did: with
        the JS parser absent, a repository of vulnerable JavaScript printed
        its parse errors and still exited 0.
        """
        return [
            path
            for path, error in self.files_with_errors
            if "parser unavailable" in error
        ]

    def gating(self, threshold: str) -> list[Finding]:
        """The findings that decide the exit code, in one place.

        Excluded: anything a baseline covers, anything below the threshold,
        and -- unless the operator opted in -- anything whose source is an
        unresolved parameter. LLM-proposed findings never gate: a model's
        claim is reported for a human, not wired to a build failure.

        In ``llm`` mode nothing gates at all. That mode exists to measure
        what the model alone reports, so the engine's findings are present
        for comparison but are not the verdict of the run; a build gated in
        that mode would be gated on a scan whose purpose was to not be one.
        The report says so in a warning rather than only here.
        """
        if self.mode == "llm":
            return []
        floor = gate_severity(threshold)
        out = []
        for finding in self.findings:
            if finding.baseline_match:
                continue
            if finding.provenance != "engine":
                continue
            if finding.taint.unresolved_source and not self.include_unresolved:
                continue
            if SEVERITY_ORDER[finding.severity] < floor:
                continue
            if finding.triage_verdict == "suppressed":
                continue
            out.append(finding)
        return out

    def counts(self) -> dict:
        by_severity: dict[str, int] = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        return {
            "total": len(self.findings),
            "by_severity": dict(
                sorted(by_severity.items(), key=lambda kv: -SEVERITY_ORDER[kv[0]])
            ),
            "baselined": sum(1 for f in self.findings if f.baseline_match),
            "unresolved_source": sum(
                1 for f in self.findings if f.taint.unresolved_source
            ),
            "llm_proposed": sum(1 for f in self.findings if f.provenance != "engine"),
            "suppressed_by_sanitizer": self.suppressed,
        }

    def rules_seen(self) -> list[str]:
        return sorted({f.taint.rule_id for f in self.findings})

    def to_dict(self) -> dict:
        return {
            "tool": {"name": "SecureCode", "version": self.tool_version},
            "root": self.root,
            "mode": self.mode,
            "started_at": self.started_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "command_line": self.command_line,
            "scope": {
                "files_scanned": self.files_scanned,
                "lines_scanned": self.lines_scanned,
                "diff_base": self.diff_base,
                "include_unresolved": self.include_unresolved,
                "files_with_errors": [
                    {"file": path, "error": err} for path, err in self.files_with_errors
                ],
            },
            "counts": self.counts(),
            "llm": self.llm,
            "dependencies": self.dependencies,
            "warnings": self.warnings,
            "findings": [f.to_dict() for f in self.findings],
        }


def duplicate_keys(findings: Iterable[Finding]) -> dict[str, int]:
    """Keys covering more than one finding.

    Surfaced rather than hidden: a baseline entry for such a key suppresses
    every finding that shares it, which is the one way a position-free
    identity can lose information.
    """
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.key] = counts.get(finding.key, 0) + 1
    return {key: n for key, n in counts.items() if n > 1}


def from_taint(
    finding: TaintFinding, file: str, snippet: str = "", **kwargs
) -> Finding:
    return Finding(taint=finding, file=file, snippet=snippet, **kwargs)


def severity_name(severity: Severity) -> str:
    return severity.value
