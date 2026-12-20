"""Running the engine over a selection and building the report.

Thin by design. The engine decides what is a finding; this module decides
nothing except how to turn a list of files into a :class:`ScanReport` and
how to attach the snippet a reviewer needs. Anything that could change a
verdict belongs in ``src/analysis``.
"""

from __future__ import annotations

import os
import time
from typing import Iterable, Optional

from src.analysis.engine import language_for, scan_file
from src.analysis.program import scan_program
from src.analysis.secrets import scan_secrets
from src.report.model import Finding, ScanReport


def _snippet(path: str, line: int) -> str:
    """The sink line, as written.

    Read from disk rather than carried through the engine so that the engine
    stays free of presentation concerns. Failure is not an error: a missing
    snippet costs a reader context, nothing more.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for index, text in enumerate(handle, start=1):
                if index == line:
                    return text.rstrip("\n")[:400]
    except OSError:
        return ""
    return ""


def run_scan(
    files: Iterable[str],
    root: str,
    *,
    include_unresolved: bool = False,
    diff_base: Optional[str] = None,
    notes: Optional[list[str]] = None,
    command_line: str = "",
    tool_version: str = "0.1.0",
    whole_program: bool = True,
    detect_secrets: bool = True,
) -> ScanReport:
    started = time.monotonic()
    report = ScanReport(
        root=root,
        diff_base=diff_base,
        include_unresolved=include_unresolved,
        command_line=command_line,
        tool_version=tool_version,
        warnings=list(notes or []),
    )

    paths = list(files)
    if whole_program:
        # One pass over the whole selection, so a value read in one module
        # and used in another is a single finding with the path across both.
        # Scanning file by file cannot see those at all.
        program = scan_program(root, paths)
        outcomes = program.outcomes
        report.warnings.extend(program.notes())
        report.cross_file_findings = program.cross_module_findings
        report.modules_indexed = program.modules_indexed
    else:
        outcomes = [scan_file(path, root) for path in paths]

    by_relative = {
        os.path.relpath(path, root).replace("\\", "/"): path for path in paths
    }

    for outcome in outcomes:
        report.files_scanned += 1
        report.lines_scanned += outcome.lines
        if outcome.error:
            report.files_with_errors.append((outcome.file, outcome.error))
            continue
        for taint in outcome.findings:
            if not taint.is_reported:
                report.suppressed += 1
                continue
            # The sink is what a reviewer opens, and with whole-program
            # analysis it is not always in the file being iterated: a flow
            # found in a route lands in the data-access module it calls.
            sink_file = taint.sink.file or outcome.file
            report.findings.append(
                Finding(
                    taint=taint,
                    file=sink_file,
                    snippet=_snippet(
                        by_relative.get(sink_file, os.path.join(root, sink_file)),
                        taint.sink.line,
                    ),
                )
            )

    # Hardcoded credentials, from the same parse tree.
    #
    # This ran only in the web API for a long time, which meant `securecode
    # scan` -- the pre-push hook, the GitHub Action, the thing that actually
    # gates a merge -- never looked for a committed key. The detector itself
    # was written and tested throughout; it was simply not connected to the
    # command that blocks a push.
    #
    # scan_secrets returns TaintFinding, so a secret travels the same report
    # pipeline, baseline and exit code as a taint finding and needs no
    # special case anywhere downstream.
    if detect_secrets:
        for relative, absolute in sorted(by_relative.items()):
            language = language_for(relative)
            if language is None:
                continue
            try:
                with open(absolute, "r", encoding="utf-8", errors="replace") as handle:
                    source = handle.read()
            except OSError:
                continue
            for secret in scan_secrets(source, relative, language):
                if not secret.is_reported:
                    report.suppressed += 1
                    continue
                report.findings.append(
                    Finding(
                        taint=secret,
                        file=relative,
                        snippet=_snippet(absolute, secret.sink.line),
                    )
                )

    report.duration_seconds = time.monotonic() - started
    return report


def read_source(root: str, relative: str) -> str:
    with open(os.path.join(root, relative), "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()
