#!/usr/bin/env python3
"""Render a SecureCode JSON report as Markdown for a PR comment.

Reads only the report. It does not re-decide the gate: that belongs to the CLI,
and a second implementation here would eventually disagree with it. The summary
says what the gate *will* do and why, and the workflow's own gate step is what
actually fails the build.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MARKER = "<!-- securecode-scan -->"

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

STEP_LABEL = {
    "source": "source",
    "assign": "assigned",
    "concat": "concatenated",
    "format": "interpolated",
    "index": "indexed",
    "attribute": "property read",
    "call_return": "returned",
    "arg_pass": "passed to callee",
    "sink": "sink",
}


def flow_chain(finding: dict, limit: int = 6) -> str:
    """One-line rendering of the analysed path, as step kinds."""
    steps = finding.get("flow") or []
    kinds = [STEP_LABEL.get(step.get("kind", ""), step.get("kind", "")) for step in steps]
    if not kinds:
        return ""
    if len(kinds) > limit:
        kinds = kinds[: limit - 1] + ["...", kinds[-1]]
    return " &rarr; ".join(kinds)


def render(report: dict, scope_label: str) -> str:
    counts = report.get("counts", {}) or {}
    by_severity = counts.get("by_severity", {}) or {}
    findings = report.get("findings", []) or []
    warnings = report.get("warnings", []) or []

    gating = [
        f
        for f in findings
        if f.get("is_reported", True)
        and not f.get("unresolved_source")
        and f.get("severity") in ("critical", "high")
    ]
    # Worst first. A reviewer reads the top of the table and stops.
    gating.sort(
        key=lambda f: (
            SEVERITY_ORDER.index(f.get("severity", "info"))
            if f.get("severity") in SEVERITY_ORDER
            else len(SEVERITY_ORDER),
            f.get("file", ""),
            (f.get("sink") or {}).get("line", 0),
        )
    )
    unconfirmed = counts.get("unresolved_source", 0)
    sanitised = counts.get("suppressed_by_sanitizer", 0)
    baselined = counts.get("baselined", 0)

    lines: list[str] = [MARKER, "## SecureCode security scan", ""]

    if gating:
        lines.append(
            f"**{len(gating)} flow(s) at or above high severity will fail this build.**"
        )
    else:
        lines.append("**No gating findings.** Nothing at or above high severity.")
    lines += ["", f"Scope: {scope_label}.", ""]

    # Counts table. Severities with no findings are omitted rather than padded
    # with zeroes, so the table says only what was measured.
    present = [s for s in SEVERITY_ORDER if by_severity.get(s)]
    if present:
        lines += ["| Severity | Findings |", "| --- | ---: |"]
        for severity in present:
            lines.append(f"| {SEVERITY_LABEL[severity]} | {by_severity[severity]} |")
        lines.append(f"| **Total** | **{counts.get('total', len(findings))}** |")
        lines.append("")

    notes = []
    if unconfirmed:
        notes.append(
            f"{unconfirmed} finding(s) start at a function parameter with no visible "
            "caller. They are real but unconfirmed, so they are reported and do not "
            "fail the build."
        )
    if sanitised:
        notes.append(
            f"{sanitised} flow(s) reached a sanitiser and were suppressed rather than "
            "dropped, so a fix can be told from a miss."
        )
    if baselined:
        notes.append(f"{baselined} finding(s) matched the accepted baseline.")
    if notes:
        lines += ["", *(f"- {note}" for note in notes), ""]

    if gating:
        lines += [
            "### Flows that gate",
            "",
            "| Severity | Where | CWE | Path from source to sink |",
            "| --- | --- | --- | --- |",
        ]
        for finding in gating[:20]:
            sink = finding.get("sink", {}) or {}
            where = f"`{finding.get('file', '?')}`:{sink.get('line', '?')}"
            function = sink.get("function")
            if function:
                where += f" in `{function}`"
            lines.append(
                "| {severity} | {where} | {cwe} | {chain} |".format(
                    severity=SEVERITY_LABEL.get(
                        finding.get("severity", ""), finding.get("severity", "")
                    ),
                    where=where,
                    cwe=finding.get("cwe", ""),
                    chain=flow_chain(finding) or "&mdash;",
                )
            )
        if len(gating) > 20:
            lines.append(f"\n_{len(gating) - 20} further gating finding(s) omitted._")
        lines.append("")

        first = gating[0]
        source = first.get("source", {}) or {}
        sink = first.get("sink", {}) or {}
        lines += [
            "<details>",
            "<summary>Worked example of the first flow</summary>",
            "",
            f"**{first.get('title', 'Finding')}** &mdash; {first.get('cwe', '')} "
            f"(`{first.get('rule_id', '')}`)",
            "",
            f"Untrusted input enters at line {source.get('line', '?')} "
            f"(`{first.get('source_symbol', '?')}`) and reaches "
            f"`{first.get('sink_callee', '?')}` argument "
            f"{first.get('sink_arg_index', '?')} at line {sink.get('line', '?')}.",
            "",
            "```",
        ]
        for step in first.get("flow", []):
            lines.append(
                "line {line:>5}  {kind:<13} {symbol}".format(
                    line=step.get("line", "?"),
                    kind=step.get("kind", ""),
                    symbol=step.get("symbol", ""),
                )
            )
        lines += ["```", ""]
        if first.get("invariant"):
            lines += [f"**What must hold:** {first['invariant']}", ""]
        lines += ["</details>", ""]

    if warnings:
        lines += ["### Analysis warnings", ""]
        lines += [f"- {warning}" for warning in warnings]
        lines.append("")

    tool = report.get("tool", {}) or {}
    name = tool.get("name", "SecureCode")
    version = tool.get("version", "")
    duration = report.get("duration_seconds")
    footer = f"_{name} {version}".rstrip()
    if duration is not None:
        footer += f" &middot; scanned in {float(duration):.2f}s"
    footer += " &middot; full evidence in the workflow artifacts and the Security tab._"
    lines.append(footer)

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", help="path to the CLI's JSON report")
    parser.add_argument("--scope", default="the whole repository")
    parser.add_argument("--output", help="write here instead of stdout")
    args = parser.parse_args(argv)

    try:
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"could not read {args.report}: {exc}", file=sys.stderr)
        return 1

    markdown = render(report, args.scope)
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
