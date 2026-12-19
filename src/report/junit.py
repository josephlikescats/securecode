"""JUnit XML output.

Every CI system can render a JUnit file, which makes this the lowest-common
denominator way to get findings in front of someone who is not going to open
a SARIF viewer. One testcase per finding; the failure text is the flow, so
the reviewer sees the path and not just a line number.

Findings a baseline covers become skipped testcases rather than vanishing:
a report where pre-existing debt is invisible is how debt stops being paid.
"""

from __future__ import annotations

from xml.sax.saxutils import escape, quoteattr

from src.analysis.rules import arg_description
from src.report.model import Finding, ScanReport


# The body of a <failure> element. CI systems show this verbatim when a test
# fails, so it carries the whole flow rather than a summary: the person reading
# it is looking at a build log, not at our UI.
def _failure_text(finding: Finding) -> str:
    taint = finding.taint
    lines = [
        f"{taint.title} ({taint.cwe}, {finding.severity})",
        "",
        f"  file   {finding.file}",
        f"  source {taint.source_symbol} at line {taint.source.line}",
        f"  sink   {arg_description(taint.sink_arg_index)} of "
        f"{taint.sink_callee} at line {taint.sink.line}",
        f"  scope  {taint.sink.function or '<module>'}",
        "",
        "  flow",
    ]
    for step in taint.flow:
        detail = f"  -- {step.detail}" if step.detail else ""
        lines.append(
            f"    line {step.location.line:>5}  {step.kind.value:<12} "
            f"{step.symbol}{detail}"
        )
    lines += ["", f"  invariant  {taint.invariant}"]
    if taint.unresolved_source:
        lines += [
            "",
            "  NOTE  the flow starts at a function parameter whose caller is "
            "not visible in this file, so reachability is unconfirmed.",
        ]
    if finding.triage_verdict:
        lines += ["", f"  triage  {finding.triage_verdict}: {finding.triage_reason}"]
    return "\n".join(lines)


# JUnit XML exists because almost every CI system can already read it. One
# <testcase> per finding, so a build dashboard that knows nothing about
# security reports shows each flow as a failing test with its own name.
#
# Note the escaping: findings contain source code, which contains angle
# brackets and ampersands, and unescaped content would produce invalid XML
# that the consumer silently drops.
def render(report: ScanReport) -> str:
    gating = {id(f) for f in report.gating("low")}
    failures = sum(1 for f in report.findings if id(f) in gating)
    skipped = sum(1 for f in report.findings if id(f) not in gating)

    out = ['<?xml version="1.0" encoding="UTF-8"?>']
    out.append(
        f"<testsuites name=\"SecureCode\" tests=\"{len(report.findings)}\" "
        f'failures="{failures}" skipped="{skipped}" '
        f'time="{report.duration_seconds:.3f}">'
    )
    out.append(
        f'  <testsuite name="securecode.taint" '
        f'tests="{len(report.findings)}" failures="{failures}" '
        f'skipped="{skipped}" time="{report.duration_seconds:.3f}">'
    )
    out.append("    <properties>")
    out.append(
        f'      <property name="filesScanned" value="{report.files_scanned}"/>'
    )
    out.append(
        f'      <property name="diffBase" value={quoteattr(report.diff_base or "")}/>'
    )
    out.append(
        f'      <property name="suppressedBySanitizer" value="{report.suppressed}"/>'
    )
    out.append("    </properties>")

    for finding in report.findings:
        name = (
            f"{finding.taint.rule_id} {finding.file}:{finding.taint.sink.line} "
            f"{finding.taint.sink_callee}"
        )
        out.append(
            f'    <testcase classname={quoteattr(finding.file)} '
            f"name={quoteattr(name)}>"
        )
        if id(finding) in gating:
            out.append(
                f'      <failure type={quoteattr(finding.taint.cwe)} '
                f"message={quoteattr(finding.taint.title)}>"
                f"{escape(_failure_text(finding))}</failure>"
            )
        else:
            reason = (
                f"baseline: {finding.baseline_match}"
                if finding.baseline_match
                else "unconfirmed source"
                if finding.taint.unresolved_source
                else f"provenance: {finding.provenance}"
                if finding.provenance != "engine"
                else "below gate"
            )
            out.append(f"      <skipped message={quoteattr(reason)}/>")
            out.append(f"      <system-out>{escape(_failure_text(finding))}</system-out>")
        out.append("    </testcase>")

    if report.warnings or report.files_with_errors:
        notes = list(report.warnings) + [
            f"{path}: {error}" for path, error in report.files_with_errors
        ]
        out.append(f"    <system-err>{escape(chr(10).join(notes))}</system-err>")

    out.append("  </testsuite>")
    out.append("</testsuites>")
    return "\n".join(out) + "\n"
