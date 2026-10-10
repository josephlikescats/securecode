"""GitLab SAST report output (security report schema 15.x).

GitLab reads this file to populate the MR security widget and the
vulnerability report. Two fields decide whether that works:

``id`` must be stable across pipelines, or GitLab treats the same finding as
a new vulnerability on every run. It is derived here from the engine's
position-free key via UUID5, so it survives reformatting and insertion above
the sink -- the churn the fingerprint study measured on line-derived
identifiers is precisely what makes a tracker unusable.

``location.file`` must be repository-relative with forward slashes, which is
why paths are normalised on the way out rather than wherever they are made.
"""

from __future__ import annotations

import json
import uuid

from src.analysis.rules import arg_description
from src.report.model import Finding, ScanReport

SCHEMA_VERSION = "15.0.6"

#: GitLab's severity vocabulary is capitalised and includes two levels the
#: engine never emits.
SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

#: A fixed namespace, so the same finding yields the same UUID on every
#: machine and every run. A random namespace would reintroduce the churn
#: this id exists to avoid.
NAMESPACE = uuid.UUID("5c2f9a1e-0b2d-4a3c-9c7e-7f4f2b1d8a60")


def _identifiers(finding: Finding) -> list[dict]:
    cwe_number = finding.taint.cwe.split("-")[-1]
    return [
        {
            "type": "securecode_rule_id",
            "name": f"SecureCode rule {finding.taint.rule_id}",
            "value": finding.taint.rule_id,
        },
        {
            "type": "cwe",
            "name": finding.taint.cwe,
            "value": cwe_number,
            "url": f"https://cwe.mitre.org/data/definitions/{cwe_number}.html",
        },
    ]


def _description(finding: Finding) -> str:
    taint = finding.taint
    chain = " -> ".join(f"{s.kind.value}:{s.symbol}" for s in taint.flow)
    parts = [
        f"Untrusted input from `{taint.source_symbol}` (line "
        f"{taint.source.line}) reaches {arg_description(taint.sink_arg_index)} "
        f"of `{taint.sink_callee}` (line {taint.sink.line}) in "
        f"`{taint.sink.function or '<module>'}`.",
        f"Flow: {chain}.",
        taint.invariant,
    ]
    if taint.unresolved_source:
        parts.append(
            "The flow starts at a function parameter whose caller is not "
            "visible in this file, so attacker reachability is unconfirmed."
        )
    if finding.baseline_match:
        parts.append(f"Covered by the baseline ({finding.baseline_match}).")
    if finding.provenance != "engine":
        parts.append(
            f"Proposed by the model pass ({finding.provenance}); not produced "
            f"by the taint engine."
        )
    if finding.triage_verdict:
        parts.append(f"Model triage: {finding.triage_verdict}. {finding.triage_reason}")
    return " ".join(parts)


def render(report: ScanReport) -> str:
    vulnerabilities = []
    for finding in report.findings:
        vulnerabilities.append(
            {
                "id": str(uuid.uuid5(NAMESPACE, finding.key)),
                "name": finding.taint.title,
                "description": _description(finding),
                "severity": SEVERITY[finding.severity],
                "solution": finding.taint.invariant,
                "location": {
                    "file": finding.file.replace("\\", "/"),
                    "start_line": finding.taint.sink.line,
                    "end_line": finding.taint.sink.end_line or finding.taint.sink.line,
                },
                "identifiers": _identifiers(finding),
                "flags": (
                    [
                        {
                            "type": "flagged-as-likely-false-positive",
                            "origin": "SecureCode model triage",
                            "description": finding.triage_reason
                            or "Model triage judged this flow not exploitable.",
                        }
                    ]
                    if finding.triage_verdict in ("not_exploitable", "suppressed")
                    else []
                ),
            }
        )

    document = {
        "version": SCHEMA_VERSION,
        "scan": {
            "start_time": report.started_at.replace("+00:00", "").split(".")[0],
            "end_time": report.started_at.replace("+00:00", "").split(".")[0],
            "status": "success",
            "type": "sast",
            "analyzer": {
                "id": "securecode",
                "name": "SecureCode",
                "version": report.tool_version,
                "vendor": {"name": "SecureCode"},
            },
            "scanner": {
                "id": "securecode",
                "name": "SecureCode taint engine",
                "version": report.tool_version,
                "vendor": {"name": "SecureCode"},
            },
        },
        "vulnerabilities": vulnerabilities,
    }
    return json.dumps(document, indent=2)
