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

from src.analysis.engine import scan_file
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

    for path in files:
        outcome = scan_file(path, root)
        report.files_scanned += 1
        report.lines_scanned += outcome.lines
        if outcome.error:
            report.files_with_errors.append((outcome.file, outcome.error))
            continue
        for taint in outcome.findings:
            if not taint.is_reported:
                report.suppressed += 1
                continue
            report.findings.append(
                Finding(
                    taint=taint,
                    file=outcome.file,
                    snippet=_snippet(path, taint.sink.line),
                )
            )

    report.duration_seconds = time.monotonic() - started
    return report


def read_source(root: str, relative: str) -> str:
    with open(os.path.join(root, relative), "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()
