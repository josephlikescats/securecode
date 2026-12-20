"""Human-readable terminal output.

Written for the developer who ran the scan locally and the engineer reading
a pipeline log, which are the same person on different days. Three rules:

* The flow is always shown. A line number alone makes the reader re-derive
  the finding; the path is what makes it actionable.
* Everything the scan could not do is printed, not just what it found. A
  parse error, a skipped formatter or an exhausted budget changes what a
  clean result means.
* ASCII only. These strings reach Windows consoles, where cp1252 raises on
  an arrow.
"""

from __future__ import annotations

from src.analysis.rules import arg_description
from src.report.model import SEVERITY_ORDER, Finding, ScanReport, duplicate_keys

# Severity markers for the terminal. ASCII, deliberately: a Windows console
# is cp1252 and raises UnicodeEncodeError on the box-drawing and arrow
# characters that would otherwise read better here.
BULLET = {
    "critical": "[CRIT]",
    "high": "[HIGH]",
    "medium": "[MED ]",
    "low": "[LOW ]",
}


# One finding, rendered as the block a developer actually reads: severity,
# rule, where the sink is, then every step of the flow with its line number,
# then what must hold for the code to be safe.
#
# `gating` changes only the presentation. A finding that will not fail the
# build is still printed -- suppressing it would hide real information -- but
# it is marked so the reader knows why the build passed.
def _finding_block(finding: Finding, gating: bool) -> list[str]:
    taint = finding.taint
    tag = BULLET[finding.severity]
    marks = []
    if finding.baseline_match:
        marks.append("baselined")
    if taint.unresolved_source:
        marks.append("unconfirmed source")
    if finding.provenance != "engine":
        marks.append(f"proposed by {finding.provenance}")
    if taint.sanitizers_seen:
        marks.append("partial sanitiser: " + ",".join(taint.sanitizers_seen))
    if not gating:
        marks.append("not gating")

    # A flow that crosses files is the thing a single-file scanner cannot
    # find, and it is also the thing a reader is most likely to misread, so
    # it is labelled and every step carries its own file.
    files_in_flow = []
    for step in taint.flow:
        name = step.location.file or finding.file
        if name not in files_in_flow:
            files_in_flow.append(name)
    crosses = len(files_in_flow) > 1
    if crosses:
        marks.append(f"crosses {len(files_in_flow)} files")
    suffix = ("  (" + "; ".join(marks) + ")") if marks else ""

    out = [
        f"{tag} {taint.title}  [{taint.cwe} {taint.rule_id}]{suffix}",
        f"       {finding.file}:{taint.sink.line} in "
        f"{taint.sink.function or '<module>'}",
    ]
    if crosses:
        places = [
            f"{step.location.file or finding.file}:{step.location.line}"
            for step in taint.flow
        ]
        width = max(len(place) for place in places)
        for step, place in zip(taint.flow, places):
            detail = f"  -- {step.detail}" if step.detail else ""
            out.append(
                f"         {place:<{width}}  {step.kind.value:<12} "
                f"{step.symbol}{detail}"
            )
    else:
        for step in taint.flow:
            detail = f"  -- {step.detail}" if step.detail else ""
            out.append(
                f"         line {step.location.line:>5}  {step.kind.value:<12} "
                f"{step.symbol}{detail}"
            )
    if finding.provenance == "engine":
        out.append(
            f"       sink: {arg_description(taint.sink_arg_index)} of "
            f"{taint.sink_callee}   confidence {taint.confidence:.2f}"
        )
    else:
        # A model proposal names a site, not a flow. Printing it in the
        # engine's vocabulary -- "argument 0 of <callee>" -- would claim an
        # analysis that did not happen.
        out.append(
            f"       site: line {taint.sink.line}, located in the file; no "
            f"data flow was analysed   model confidence {taint.confidence:.2f}"
        )
    if finding.triage_verdict:
        confidence = (
            f" ({finding.triage_confidence:.2f})"
            if finding.triage_confidence is not None
            else ""
        )
        out.append(f"       triage: {finding.triage_verdict}{confidence}")
        if finding.triage_reason:
            out.append(f"         {finding.triage_reason}")
    out.append(f"       fix: {taint.invariant}")
    if finding.repair:
        out += _repair_block(finding.repair)
    out.append("")
    return out


# A model-proposed patch, shown only when the engine verified it: the file
# still parses, the finding is gone, nothing new appeared. Printed as a diff
# for a human to apply; nothing here writes to the working tree.
def _repair_block(repair: dict) -> list[str]:
    """A proposed patch, and what the engine said about it.

    A rejected proposal is printed too, with the reasons. It is the honest
    report -- the model was asked, it answered, and the analyser did not
    accept it -- and the reasons are usually about the finding rather than
    about the model: a flow that cannot be fixed inside its own window is
    telling you where the real repair belongs.
    """
    attempts = repair.get("attempts", 1)
    if not repair.get("accepted"):
        out = [
            f"       patch: not accepted after {attempts} attempt(s) "
            f"-- the engine rejected it"
        ]
        for reason in repair.get("reasons", []):
            out.append(f"         - {reason}")
        return out

    out = [
        f"       patch: accepted, verified by re-scanning the patched file "
        f"({attempts} attempt(s), not applied)"
    ]
    if repair.get("explanation"):
        out.append(f"         {repair['explanation']}")
    if repair.get("behaviour_change"):
        out.append(
            "         NOTE: the model reports this changes behaviour for "
            "some input -- read it before applying"
        )
    if repair.get("notes"):
        out.append(f"         note: {repair['notes']}")
    for line in (repair.get("diff") or "").splitlines():
        out.append(f"         {line}")
    return out


# The default output. Ends with the counts that must travel with any claim
# about a scan: how many files, how many findings, how many were unconfirmed,
# how many were suppressed by a sanitiser, how many files failed to parse, and
# the gate's verdict.
#
# "Files that could not be analysed" is printed separately from "files with no
# findings" on purpose. They are different results and a summary that merges
# them would report a parse failure as a pass.
def render(report: ScanReport, threshold: str = "high") -> str:
    gating_ids = {id(f) for f in report.gating(threshold)}
    out: list[str] = []

    ordered = sorted(
        report.findings,
        key=lambda f: (
            -SEVERITY_ORDER[f.severity],
            f.file,
            f.taint.sink.line,
        ),
    )
    for finding in ordered:
        out += _finding_block(finding, id(finding) in gating_ids)

    counts = report.counts()
    scope = f"{report.files_scanned} files, {report.lines_scanned} lines"
    if report.diff_base:
        scope += f" changed against {report.diff_base}"
    out.append(f"scanned     {scope} in {report.duration_seconds:.2f}s")

    severities = ", ".join(f"{n} {name}" for name, n in counts["by_severity"].items())
    out.append(f"findings    {counts['total']}" + (f"  ({severities})" if severities else ""))
    if counts["baselined"]:
        out.append(f"baselined   {counts['baselined']} (pre-existing, not gating)")
    if counts["unresolved_source"]:
        out.append(
            f"unconfirmed {counts['unresolved_source']} sourced at a parameter "
            f"whose caller is not in the file"
            + ("" if report.include_unresolved else " (not gating)")
        )
    if report.cross_file_findings:
        out.append(
            f"cross-file  {report.cross_file_findings} finding(s) whose source "
            f"and sink are in different files"
        )
    if counts["llm_proposed"]:
        out.append(
            f"proposed    {counts['llm_proposed']} by the model pass "
            f"(review only, never gating)"
        )
    if report.suppressed:
        out.append(
            f"suppressed  {report.suppressed} flows neutralised by a recognised "
            f"sanitiser"
        )

    duplicates = duplicate_keys(report.findings)
    if duplicates:
        out.append(
            f"note        {len(duplicates)} identity key(s) cover more than one "
            f"finding, so one baseline entry would suppress several"
        )

    if report.llm:
        spent = report.llm.get("cost_usd")
        out.append(
            f"model       {report.llm.get('model')}  "
            f"{report.llm.get('calls', 0)} calls  "
            f"{report.llm.get('input_tokens', 0)} in / "
            f"{report.llm.get('output_tokens', 0)} out"
            + (f"  ${spent:.4f}" if spent is not None else "")
        )

    # Dependency advisories, printed before the parse errors so the two
    # kinds of "what else do you know" sit together above the gate line.
    if report.dependencies:
        deps = report.dependencies
        status = deps.get("status", "ok")
        checked = deps.get("checked", 0)
        vulns = report.vulnerable_dependencies()
        where = ", ".join(deps.get("manifests") or []) or "no manifest"
        if status == "unavailable":
            # The important case. An empty list here means nothing is KNOWN,
            # which must never read like nothing was found.
            out.append(
                f"deps        NOT CHECKED -- advisory database unreachable "
                f"({where})"
            )
            detail = deps.get("detail")
            if detail:
                out.append(f"              {detail}")
        else:
            label = "degraded" if status == "degraded" else "checked"
            out.append(
                f"deps        {len(vulns)} advisory(ies) across {checked} "
                f"pinned dependency(ies) {label} ({where})"
            )
            for vuln in vulns[:10]:
                fixed = vuln.get("fixed_version")
                fix = f" -- fixed in {fixed}" if fixed else " -- no fix listed"
                out.append(
                    f"              [{str(vuln.get('severity', '?')).upper()}] "
                    f"{vuln.get('package')} {vuln.get('version')} "
                    f"{vuln.get('id')}{fix}"
                )
            if len(vulns) > 10:
                out.append(f"              ... and {len(vulns) - 10} more")
            for item in (deps.get("skipped") or [])[:5]:
                # The checker reports these as {"dependency": ..., "reason": ...}
                if isinstance(item, dict):
                    name = item.get("dependency")
                    why = item.get("reason")
                else:  # a plain pair, as the CLI merge may produce
                    name, why = item[0], item[1]
                out.append(f"              not checked: {name} ({why})")

    if report.files_with_errors:
        out.append(f"errors      {len(report.files_with_errors)} files not analysed")
        for path, error in report.files_with_errors[:10]:
            out.append(f"              {path}: {error}")
        if len(report.files_with_errors) > 10:
            out.append(f"              ... and {len(report.files_with_errors) - 10} more")

    for warning in report.warnings:
        out.append(f"warning     {warning}")

    # A missing parser makes the whole verdict void, so it is said here
    # rather than letting the reader see "passing" next to an exit code of 2.
    missing = report.unavailable_parsers()
    if missing:
        out.append(
            f"gate        VOID -- no parser for {len(missing)} file(s); "
            f"that language was not analysed"
        )
        return "\n".join(out) + "\n"

    gating = report.gating(threshold)
    gating_deps = report.gating_dependencies(threshold)
    if gating or gating_deps:
        parts = []
        if gating:
            parts.append(f"{len(gating)} finding(s)")
        if gating_deps:
            parts.append(f"{len(gating_deps)} dependency advisory(ies)")
        out.append(
            f"gate        {' and '.join(parts)} at or above {threshold} -- failing"
        )
    else:
        qualifier = (
            " in the changed files" if report.diff_base else ""
        )
        out.append(f"gate        nothing at or above {threshold}{qualifier} -- passing")

    return "\n".join(out) + "\n"
