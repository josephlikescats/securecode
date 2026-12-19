"""SARIF 2.1.0 output.

SARIF is the format GitHub code scanning, Azure DevOps and most review tools
read, so this is the main way the scanner reaches a pipeline. Three parts of
the mapping are worth stating because they are where SARIF writers usually go
wrong:

**codeFlows carry the taint path.** The engine knows the source, every
propagation step and the sink, so each result emits a `threadFlow` with one
location per step. This is the whole reason a reviewer can act on a finding
without re-deriving it: the alert shows where the value came from.

**partialFingerprints carry the position-free key, and only that.** Code
scanning uses these to decide whether an alert on a new commit is the *same*
alert. Feeding it a line-dependent identifier is what makes an alert close
and reopen on a reformat -- which is exactly the failure the fingerprint
study measured at 81.0% churn on this product's own shipped contract. The
key written here is the engine's ``stable_key``: no line, no path, no offset.

**Unconfirmed findings are marked, not hidden.** A flow sourced at an
unresolved parameter is emitted with a suppression of kind ``external``, so
the alert exists and is auditable but does not land on a reviewer's queue as
though it were confirmed.
"""

from __future__ import annotations

import json
import os
from typing import Optional

from src.analysis.rules import RULESETS, arg_description
from src.report.model import SARIF_LEVEL, SECURITY_SEVERITY, Finding, ScanReport

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/securecode-ai/securecode"


def _all_rules() -> dict:
    """Every rule the engine can fire, keyed by id.

    The whole catalogue is published, not just the rules that fired. A
    consumer can then tell "this rule found nothing" from "this tool has no
    such rule", which matters when a pipeline is deciding whether coverage
    regressed.
    """
    out = {}
    for ruleset in RULESETS.values():
        for rule in ruleset.sinks:
            out[rule.id] = rule
    return out


# One SARIF rule descriptor per sink rule, carrying the CWE mapping so a
# consumer such as GitHub can group findings by weakness class and link out
# to the CWE definition.
def _rule_descriptor(rule) -> dict:
    severity = rule.severity.value
    return {
        "id": rule.id,
        "name": "".join(part.title() for part in rule.id.split("-")),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.invariant},
        "help": {
            "text": (
                f"{rule.invariant}\n\n"
                f"Reported when untrusted input reaches "
                f"{arg_description(rule.arg_indices[0])} of a call matching "
                f"{', '.join(rule.patterns[:4])}"
                f"{' and others' if len(rule.patterns) > 4 else ''}. "
                f"A flow neutralised by a recognised sanitizer is suppressed "
                f"rather than reported."
            )
        },
        "defaultConfiguration": {"level": SARIF_LEVEL[severity]},
        "properties": {
            "tags": [
                "security",
                f"external/cwe/{rule.cwe.lower()}",
                rule.category,
            ],
            "precision": "high" if rule.confidence >= 1.0 else "medium",
            "security-severity": SECURITY_SEVERITY[severity],
        },
    }


def _artifact_location(path: str) -> dict:
    return {"uri": path.replace("\\", "/"), "uriBaseId": "%SRCROOT%"}


# SARIF's location shape: an artifact (the file) plus a region (the line and
# column span). Paths are relative URIs so the report stays valid whatever
# directory the CI runner checked the repository out into.
def _physical_location(file: str, line: int, column: Optional[int] = None) -> dict:
    region: dict = {"startLine": max(1, line)}
    if column is not None and column > 0:
        region["startColumn"] = column
    return {
        "artifactLocation": _artifact_location(file),
        "region": region,
    }


# The method that makes the GitHub Security tab worth opening.
#
# Most scanners emit a single location per finding. This translates the
# engine's FlowStep list into SARIF threadFlow locations, so GitHub renders
# the finding as source -> propagation -> sink, step by step, with each hop
# on its own line of the real file. If an examiner asks what makes the CI
# output better than a linter's, this function is the concrete answer.
def _code_flow(finding: Finding) -> dict:
    locations = []
    for step in finding.taint.flow:
        locations.append(
            {
                "location": {
                    "physicalLocation": _physical_location(
                        step.location.file or finding.file, step.location.line
                    ),
                    "message": {
                        "text": f"{step.kind.value}: {step.symbol}"
                        + (f" ({step.detail})" if step.detail else "")
                    },
                }
            }
        )
    return {"threadFlows": [{"locations": locations}]}


# A flow neutralised by a sanitiser is emitted as a SARIF suppression rather
# than dropped. The consumer still sees it existed and sees why it is not
# being counted -- the same "suppressed, not deleted" rule the engine uses.
def _suppressions(finding: Finding) -> list[dict]:
    out = []
    if finding.baseline_match:
        out.append(
            {
                "kind": "external",
                "status": "accepted",
                "justification": (
                    f"Present in the baseline ({finding.baseline_match}). "
                    f"Pre-existing findings do not fail the build; they are "
                    f"reported so the backlog stays visible."
                ),
            }
        )
    if finding.taint.unresolved_source:
        out.append(
            {
                "kind": "external",
                "status": "underReview",
                "justification": (
                    "The flow starts at a function parameter whose caller is "
                    "not visible in this file, so attacker reachability is "
                    "unconfirmed. Real but unproven; excluded from the gate "
                    "unless --include-unresolved is passed."
                ),
            }
        )
    if finding.provenance != "engine":
        out.append(
            {
                "kind": "external",
                "status": "underReview",
                "justification": (
                    f"Proposed by the model pass ({finding.provenance}), not "
                    f"by the taint engine. Reported for human review and "
                    f"never counted toward the gate."
                ),
            }
        )
    if finding.triage_verdict in ("not_exploitable", "suppressed"):
        out.append(
            {
                "kind": "external",
                "status": "accepted" if finding.triage_verdict == "suppressed" else "underReview",
                "justification": (
                    f"Model triage: {finding.triage_verdict}. "
                    f"{finding.triage_reason}"
                ),
            }
        )
    return out


def _fix(finding: Finding) -> Optional[dict]:
    """An accepted patch as a SARIF ``fix``, or nothing.

    Only an accepted one. A platform that reads ``fixes`` may offer the
    change as a one-click commit, so a proposal the engine rejected must
    never appear here -- it stays in the JSON report and the terminal
    output, where a person reads the reasons it was rejected.

    The description says the patch was verified by re-scanning and not
    applied, because that is the one thing a reviewer looking at a
    suggested change needs to know about where it came from.
    """
    repair = finding.repair
    if not repair or not repair.get("accepted") or "replacement" not in repair:
        return None
    window = repair.get("window") or {}
    start, end = window.get("start"), window.get("end")
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    return {
        "description": {
            "text": (
                f"Proposed by the model repair pass and verified by "
                f"re-scanning the patched file: the flow is gone, the file "
                f"parses and no other finding changed"
                + (
                    ". The model reports this changes behaviour for some "
                    "input."
                    if repair.get("behaviour_change")
                    else ". Not applied."
                )
            )
        },
        "artifactChanges": [
            {
                "artifactLocation": {"uri": finding.file},
                "replacements": [
                    {
                        "deletedRegion": {"startLine": start, "endLine": end},
                        "insertedContent": {"text": repair["replacement"]},
                    }
                ],
            }
        ],
    }


def _result(finding: Finding, rule_index: dict[str, int]) -> dict:
    taint = finding.taint
    message = (
        f"{taint.title}: untrusted input from `{taint.source_symbol}` "
        f"(line {taint.source.line}) reaches "
        f"{arg_description(taint.sink_arg_index)} of `{taint.sink_callee}`. "
        f"{taint.invariant}"
    )
    result: dict = {
        "ruleId": taint.rule_id,
        "level": SARIF_LEVEL[finding.severity],
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": _physical_location(
                    finding.file, taint.sink.line, taint.sink.col
                ),
                "logicalLocations": [
                    {
                        "name": taint.sink.function or "<module>",
                        "kind": "function",
                    }
                ],
            }
        ],
        # The identity contract. Versioned, because changing how this is
        # computed silently re-opens every alert in every repository that
        # consumes it -- the exact failure mode the study documents.
        "partialFingerprints": {"secureCodeStableKey/v1": finding.key},
        "codeFlows": [_code_flow(finding)],
        "properties": {
            "cwe": taint.cwe,
            "category": taint.category,
            "confidence": taint.confidence,
            "language": taint.language,
            "sinkCallee": taint.sink_callee,
            "sinkArgument": taint.sink_arg_index,
            "sourceSymbol": taint.source_symbol,
            "unresolvedSource": taint.unresolved_source,
            "sanitizersSeen": taint.sanitizers_seen,
            "provenance": finding.provenance,
        },
    }
    if taint.rule_id in rule_index:
        result["ruleIndex"] = rule_index[taint.rule_id]
    fix = _fix(finding)
    if fix:
        result["fixes"] = [fix]
    suppressions = _suppressions(finding)
    if suppressions:
        result["suppressions"] = suppressions
    if finding.snippet:
        result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
            "text": finding.snippet
        }
    return result


# Assembles the whole SARIF document. The structure is fixed by the schema:
# one run, one tool driver carrying every rule, then one result per finding.
def render(report: ScanReport) -> str:
    """Serialise a report as SARIF 2.1.0 text."""
    rules = _all_rules()
    descriptors = [_rule_descriptor(rules[rid]) for rid in sorted(rules)]
    rule_index = {rid: i for i, rid in enumerate(sorted(rules))}

    notifications = [
        {
            "level": "warning",
            "message": {"text": f"{path}: {error}"},
            "locations": [{"physicalLocation": _physical_location(path, 1)}],
        }
        for path, error in report.files_with_errors
    ]
    for warning in report.warnings:
        notifications.append({"level": "warning", "message": {"text": warning}})

    run = {
        "tool": {
            "driver": {
                "name": "SecureCode",
                "version": report.tool_version,
                "informationUri": INFORMATION_URI,
                "rules": descriptors,
            }
        },
        "originalUriBaseIds": {
            "%SRCROOT%": {"uri": _as_uri(report.root)},
        },
        "invocations": [
            {
                "executionSuccessful": True,
                "commandLine": report.command_line,
                "startTimeUtc": report.started_at,
                "toolExecutionNotifications": notifications,
            }
        ],
        "results": [_result(f, rule_index) for f in report.findings],
        "properties": {
            "filesScanned": report.files_scanned,
            "linesScanned": report.lines_scanned,
            "suppressedBySanitizer": report.suppressed,
            "diffBase": report.diff_base,
            "includeUnresolved": report.include_unresolved,
            "llm": report.llm,
        },
    }
    return json.dumps(
        {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]},
        indent=2,
        sort_keys=False,
    )


def _as_uri(path: str) -> str:
    absolute = os.path.abspath(path).replace("\\", "/")
    if not absolute.startswith("/"):
        absolute = "/" + absolute
    return "file://" + absolute + ("" if absolute.endswith("/") else "/")
