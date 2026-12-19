"""The three model passes, and the rules they run under.

This is the module the CLI imports when ``--mode`` is not ``engine`` or
``--repair`` is passed. It owns no analysis of its own: it arranges what the
model is shown, and hands every answer to something that can check it.

The passes, and what each is allowed to change:

``triage``
    Judges one engine finding at a time. Writes ``triage_verdict``,
    ``triage_reason`` and ``triage_confidence``. It cannot remove a finding.
    With ``--triage-suppress`` a confident ``not_exploitable`` becomes the
    verdict string ``suppressed``, which is the one value the gate reads --
    and the model's own verdict is kept verbatim in the reason, so the
    report never loses what was actually said.

``discovery``
    Looks for classes the rule catalogue has no rule for. Every proposal
    must name a line and quote the code on it, and is dropped unless
    :func:`src.agent.oracle.confirm_proposed_finding` can locate that code
    in the file. Survivors enter the report with ``provenance="model"``,
    which excludes them from the gate by construction
    (:meth:`ScanReport.gating`).

``repair``
    Proposes a patch and has the engine re-scan it. Only an accepted patch
    is reported, and even then as a diff: nothing here writes to a working
    tree.

Four rules hold across all three, and each one is a thing that would
otherwise go wrong quietly:

1. **Partial work is kept and labelled.** An exhausted budget, a refusal or
   a missing SDK ends the pass and appends a warning that travels in every
   report format. It never discards the annotations already made, and it
   never lets a half-finished pass read as a complete one: the counts in
   ``report.llm`` say how many of how many were examined.
2. **A model answer is never the last word.** Triage annotates, discovery
   is confirmed against the file, repair is verified by re-scanning. The
   exit code is still the engine's.
3. **Cost is measured.** From the responses' own usage figures, against a
   published price table; an unpriced model reports null rather than a
   guess.
4. **What was not looked at is reported.** Discovery is capped, so "the
   model found nothing" must never be mistaken for "the model read
   everything". ``files_examined`` sits beside ``files_scanned`` for that
   reason.
"""

from __future__ import annotations

import difflib
import os
from dataclasses import dataclass, field
from typing import Callable, Optional

from src.agent.client import (
    AgentUnavailable,
    BudgetExhausted,
    ClaudeClient,
    ModelRefused,
    Response,
)
from src.agent.oracle import confirm_proposed_finding, verify, window_for
from src.agent.prompts import DISCOVERY_SYSTEM, REPAIR_SYSTEM, TRIAGE_SYSTEM
from src.analysis.engine import language_for
from src.analysis.ir import FlowStep, Location, Severity, StepKind, TaintFinding
from src.analysis.rules import arg_description
from src.report.model import SEVERITY_ORDER, Finding, ScanReport

#: A confident ``not_exploitable`` is required before a verdict is allowed to
#: leave the gate, and only when the operator passed --triage-suppress. The
#: prompt already forbids using that verdict for "probably fine", so this is
#: a second barrier on the same claim rather than a substitute for the first.
# A model verdict below this confidence never removes a finding from the
# gate, even when --triage-suppress is given. Two barriers rather than one:
# the flag is the user's consent, this is the model's own certainty.
SUPPRESS_CONFIDENCE = 0.8

#: Caps. Each exists to bound spend on a large repository, and each is
#: reported in ``report.llm`` so a capped run cannot be read as a full one.
# Hard caps on how much work a single run can ask a model to do. These are
# cost controls, not quality controls: without them one scan of a large
# repository could spend arbitrarily much money. The budget in --budget-usd
# is the other half, measured rather than estimated.
MAX_TRIAGE = 40
MAX_DISCOVERY_FILES = 12
MAX_REPAIR = 10
MAX_REPAIR_ATTEMPTS = 2

#: Discovery sends whole files. Past this many characters the file is sent
#: truncated and the proposal set is marked partial for that file.
MAX_FILE_CHARS = 48_000


# Tool schemas, not free text. The model is required to answer in a shape we
# can validate, so a malformed or chatty reply is a parse failure we detect
# rather than prose we try to interpret.
TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["exploitable", "not_exploitable", "uncertain"],
        },
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "reason": {"type": "string"},
        "evidence_lines": {"type": "array", "items": {"type": "integer"}},
        "needed": {
            "type": "string",
            "description": "What you would have to see to decide. Empty if you decided.",
        },
    },
    "required": ["verdict", "confidence", "reason"],
    "additionalProperties": False,
}

DISCOVERY_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "line": {"type": "integer"},
                    "code": {
                        "type": "string",
                        "description": "The code on that line, copied exactly.",
                    },
                    "cwe": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low"],
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["certain", "likely", "uncertain"],
                    },
                    "rationale": {"type": "string"},
                    "fix": {"type": "string"},
                },
                "required": [
                    "title", "line", "code", "cwe", "severity", "confidence",
                    "rationale",
                ],
                "additionalProperties": False,
            },
        }
    },
    "required": ["findings"],
    "additionalProperties": False,
}

REPAIR_SCHEMA = {
    "type": "object",
    "properties": {
        "replacement": {
            "type": "string",
            "description": "The full replacement for the window, without line numbers.",
        },
        "explanation": {"type": "string"},
        "notes": {"type": "string"},
        "behaviour_change": {"type": "boolean"},
    },
    "required": ["replacement", "explanation"],
    "additionalProperties": False,
}

#: The model's own confidence word, as a number. Deliberately capped below
#: 1.0: a proposal confirmed only by locating its quoted line is weaker
#: evidence than an analysed flow, whatever the model says about it.
# Models are poor at calibrated numeric confidence and better at ordinal
# words, so the schema asks for a word and the mapping happens here, where it
# is visible and adjustable. None of these reach 1.0: a model's opinion never
# carries the weight of an analysed flow.
CONFIDENCE_WORDS = {"certain": 0.7, "likely": 0.5, "uncertain": 0.3}


# Raised when the budget is exhausted mid-pass. It unwinds to the caller,
# which records what was completed and returns the engine's findings intact.
# A model layer running out of money must degrade the run, never fail it.
class _Halt(Exception):
    """The pass cannot continue. Carries the warning to report."""


@dataclass
class PassStats:
    """What each pass did, including what it did not get to."""

    triage_examined: int = 0
    triage_eligible: int = 0
    triage_verdicts: dict = field(default_factory=dict)
    triage_suppressed: int = 0
    discovery_files_examined: int = 0
    discovery_files_eligible: int = 0
    discovery_proposed: int = 0
    discovery_confirmed: int = 0
    discovery_dropped: int = 0
    discovery_truncated_files: int = 0
    repair_attempted: int = 0
    repair_eligible: int = 0
    repair_accepted: int = 0
    repair_rejected: int = 0
    refusals: int = 0

    def to_dict(self) -> dict:
        return {
            "triage": {
                "examined": self.triage_examined,
                "eligible": self.triage_eligible,
                "verdicts": dict(sorted(self.triage_verdicts.items())),
                "removed_from_gate": self.triage_suppressed,
            },
            "discovery": {
                "files_examined": self.discovery_files_examined,
                "files_eligible": self.discovery_files_eligible,
                "proposed": self.discovery_proposed,
                "confirmed": self.discovery_confirmed,
                "dropped_unlocatable": self.discovery_dropped,
                "files_sent_truncated": self.discovery_truncated_files,
            },
            "repair": {
                "eligible": self.repair_eligible,
                "attempted": self.repair_attempted,
                "accepted": self.repair_accepted,
                "rejected": self.repair_rejected,
                "verified_by": "engine re-scan of the patched file",
            },
            "refusals": self.refusals,
        }


# Reads a file for a model pass, returning None rather than raising. A file
# that vanished between scanning and triage is not worth failing a run over.
def _read(root: str, relative: str) -> Optional[str]:
    try:
        with open(
            os.path.join(root, relative), "r", encoding="utf-8", errors="replace"
        ) as handle:
            return handle.read()
    except OSError:
        return None


def _severity_rank(finding: Finding) -> int:
    return -SEVERITY_ORDER[finding.severity]


# How a finding is presented to the model: the analysed flow in words, not
# the raw file. The engine has already done the hard part, and handing over
# its conclusion rather than the source keeps the model's job to judgement
# instead of re-deriving the analysis.
def _describe(finding: Finding) -> str:
    """One finding as text, line-numbered against the file it came from.

    No prose and no adjectives: the model is being asked to judge a flow,
    and anything here that characterises the flow as serious would be
    leading it.
    """
    taint = finding.taint
    lines = [
        f"file:      {finding.file}  ({taint.language})",
        f"rule:      {taint.rule_id}   {taint.cwe}",
        f"title:     {taint.title}",
        f"source:    line {taint.source.line}, symbol `{taint.source_symbol}`"
        + ("  [unresolved: a parameter with no visible caller]"
           if taint.unresolved_source else ""),
        f"sink:      line {taint.sink.line}, {arg_description(taint.sink_arg_index)}"
        f" of `{taint.sink_callee}`",
        f"function:  {taint.sink.function or '<module scope>'}",
        "flow:",
    ]
    for step in taint.flow:
        detail = f"   -- {step.detail}" if step.detail else ""
        lines.append(
            f"  line {step.location.line:>5}  {step.kind.value:<12} "
            f"{step.symbol}{detail}"
        )
    if taint.sanitizers_seen:
        lines.append(
            "sanitizers seen on the path (none of which neutralised it): "
            + ", ".join(taint.sanitizers_seen)
        )
    lines.append(f"invariant: {taint.invariant}")
    return "\n".join(lines)


# -- pass 1: triage --------------------------------------------------------


def _triage(
    report: ScanReport,
    root: str,
    client: ClaudeClient,
    stats: PassStats,
    *,
    triage_suppress: bool,
    progress: Callable[[str], None],
    limit: int,
) -> None:
    candidates = [
        f
        for f in report.findings
        if f.provenance == "engine" and not f.baseline_match
    ]
    candidates.sort(key=lambda f: (_severity_rank(f), f.file, f.taint.sink.line))
    stats.triage_eligible = len(candidates)
    selected = candidates[:limit]
    if not selected:
        return
    progress(f"triage: judging {len(selected)} of {len(candidates)} finding(s)")

    for finding in selected:
        source = _read(root, finding.file)
        if source is None:
            continue
        window = window_for(source, finding.taint, pad=10)
        message = (
            f"{_describe(finding)}\n\n"
            f"source, lines {window.start}-{window.end} of "
            f"{finding.file}:\n\n{window.numbered()}"
        )
        try:
            answer = client.ask(
                TRIAGE_SYSTEM,
                [{"role": "user", "content": message}],
                schema=TRIAGE_SCHEMA,
                max_tokens=2000,
            ).json()
        except BudgetExhausted as exc:
            raise _Halt(
                f"the model budget ran out during triage after "
                f"{stats.triage_examined} of {len(candidates)} finding(s); "
                f"the rest carry no verdict ({exc})"
            ) from exc
        except AgentUnavailable as exc:
            raise _Halt(f"the model layer became unavailable during triage: {exc}") from exc
        except ModelRefused:
            stats.refusals += 1
            continue

        verdict = str(answer.get("verdict", "uncertain"))
        reason = str(answer.get("reason", "")).strip()
        confidence = answer.get("confidence")
        confidence = float(confidence) if isinstance(confidence, (int, float)) else None
        needed = str(answer.get("needed", "")).strip()
        if verdict == "uncertain" and needed:
            reason = f"{reason} Would need: {needed}" if reason else f"Would need: {needed}"

        stats.triage_examined += 1
        stats.triage_verdicts[verdict] = stats.triage_verdicts.get(verdict, 0) + 1

        finding.triage_confidence = confidence
        if (
            triage_suppress
            and verdict == "not_exploitable"
            and (confidence or 0.0) >= SUPPRESS_CONFIDENCE
        ):
            # The gate reads this one string. The verdict it replaces is kept
            # in the reason, so no report loses the model's actual answer.
            finding.triage_verdict = "suppressed"
            finding.triage_reason = (
                f"removed from the gate under --triage-suppress; model verdict "
                f"not_exploitable at confidence {confidence:.2f}: {reason}"
            )
            stats.triage_suppressed += 1
        else:
            finding.triage_verdict = verdict
            finding.triage_reason = reason
            if verdict == "not_exploitable" and not triage_suppress:
                finding.triage_reason = (
                    f"{reason} (still gating: --triage-suppress was not passed)"
                )

    if len(candidates) > len(selected):
        report.warnings.append(
            f"triage examined {len(selected)} of {len(candidates)} eligible "
            f"findings (cap {limit}); the remainder carry no model verdict"
        )


# -- pass 2: discovery ----------------------------------------------------


def _discovery_files(
    report: ScanReport, root: str, files: Optional[list[str]]
) -> list[str]:
    """Which files the discovery pass reads, in a fixed order.

    Files the engine already found something in come first: a file with one
    SQL injection is a file written without much thought about input, and
    the classes the catalogue cannot see tend to be in the same place. Then
    everything else, sorted, so two runs over one tree pick the same files.
    """
    with_findings = sorted(
        {f.file for f in report.findings if f.provenance == "engine"}
    )
    rest: list[str] = []
    for path in files or []:
        relative = (
            os.path.relpath(path, root).replace("\\", "/")
            if os.path.isabs(path)
            else path.replace("\\", "/")
        )
        if relative not in with_findings:
            rest.append(relative)
    return with_findings + sorted(set(rest))


def _synthesise(
    proposal: dict, relative: str, language: str, located_note: str
) -> Optional[TaintFinding]:
    """A confirmed model proposal, as a finding the report can carry.

    This is the one place in the project where a :class:`TaintFinding` is
    built from something other than analysis, and it is built to be
    impossible to mistake for one:

    * ``rule_id`` is prefixed ``model-``, so it cannot collide with the
      catalogue and shows as such in SARIF, JUnit and the table;
    * the flow has exactly one step, of kind ``sink``, because a reported
      site is not a path -- no propagation was derived and none is claimed;
    * ``unresolved_source`` is set, which keeps it out of the gate a second
      way, independently of ``provenance``;
    * ``confidence`` comes from the model's own confidence word through a
      table that tops out at 0.7.
    """
    line = proposal.get("line")
    if not isinstance(line, int):
        return None
    cwe = str(proposal.get("cwe", "")).strip().upper()
    if not cwe.startswith("CWE-") or not cwe[4:].isdigit():
        cwe = "CWE-unknown"
    rule_id = f"model-{cwe.lower()}" if cwe != "CWE-unknown" else "model-proposed"
    try:
        severity = Severity(str(proposal.get("severity", "medium")).lower())
    except ValueError:
        severity = Severity.MEDIUM

    code = str(proposal.get("code", "")).strip()
    rationale = str(proposal.get("rationale", "")).strip()
    location = Location(file=relative, line=line, col=0)
    step = FlowStep(
        kind=StepKind.SINK,
        symbol=code[:120] or "<reported site>",
        location=location,
        detail=located_note,
    )
    return TaintFinding(
        rule_id=rule_id,
        cwe=cwe,
        category="model-proposed",
        severity=severity,
        title=str(proposal.get("title", "")).strip() or "Model-proposed finding",
        source=location,
        sink=location,
        flow=[step],
        sink_callee=code[:120] or "<reported site>",
        sink_arg_index=0,
        source_symbol="<not analysed>",
        language=language,
        invariant=str(proposal.get("fix", "")).strip()
        or "Reviewed by a human before acting: no data flow was analysed.",
        confidence=CONFIDENCE_WORDS.get(
            str(proposal.get("confidence", "uncertain")).lower(), 0.3
        ),
        unresolved_source=True,
    )


def _discovery(
    report: ScanReport,
    root: str,
    client: ClaudeClient,
    stats: PassStats,
    *,
    files: Optional[list[str]],
    independent: bool,
    progress: Callable[[str], None],
    limit: int,
) -> None:
    candidates = _discovery_files(report, root, files)
    stats.discovery_files_eligible = len(candidates)
    selected = candidates[:limit]
    if not selected:
        return
    progress(
        f"discovery: reading {len(selected)} of {len(candidates)} file(s)"
        + (" without the engine's findings (independent arm)" if independent else "")
    )

    by_file: dict[str, list[Finding]] = {}
    for finding in report.findings:
        if finding.provenance == "engine":
            by_file.setdefault(finding.file, []).append(finding)

    proposed: list[Finding] = []
    for relative in selected:
        source = _read(root, relative)
        if source is None:
            continue
        language = language_for(relative) or "unknown"
        truncated = len(source) > MAX_FILE_CHARS
        if truncated:
            stats.discovery_truncated_files += 1
        body = source[:MAX_FILE_CHARS]
        numbered = "\n".join(
            f"{i:>5} | {text}" for i, text in enumerate(body.splitlines(), start=1)
        )

        if independent:
            preamble = (
                "No analyser findings are provided for this file. This run is "
                "an independent arm: report every security problem you can "
                "locate, including injection and path-traversal flows that a "
                "taint analyser would also find."
            )
        elif by_file.get(relative):
            preamble = "The analyser already reported these in this file. Do not re-report them:\n\n" + "\n\n".join(
                _describe(f) for f in by_file[relative]
            )
        else:
            preamble = "The analyser reported nothing in this file."

        message = (
            f"file: {relative}  ({language})\n\n{preamble}\n\n"
            + (
                f"NOTE: this file is {len(source)} characters and was "
                f"truncated to the first {MAX_FILE_CHARS}. Do not report "
                f"anything beyond the last line shown.\n\n"
                if truncated
                else ""
            )
            + f"source:\n\n{numbered}"
        )
        try:
            answer = client.ask(
                DISCOVERY_SYSTEM,
                [{"role": "user", "content": message}],
                schema=DISCOVERY_SCHEMA,
                max_tokens=4000,
            ).json()
        except BudgetExhausted as exc:
            raise _Halt(
                f"the model budget ran out during discovery after "
                f"{stats.discovery_files_examined} of {len(candidates)} "
                f"file(s) ({exc})"
            ) from exc
        except AgentUnavailable as exc:
            raise _Halt(
                f"the model layer became unavailable during discovery: {exc}"
            ) from exc
        except ModelRefused:
            stats.refusals += 1
            continue

        stats.discovery_files_examined += 1
        for proposal in answer.get("findings") or []:
            if not isinstance(proposal, dict):
                continue
            stats.discovery_proposed += 1
            line = proposal.get("line")
            if not isinstance(line, int):
                stats.discovery_dropped += 1
                continue
            located, note = confirm_proposed_finding(
                source, relative, line, str(proposal.get("code", ""))
            )
            if not located:
                stats.discovery_dropped += 1
                continue
            taint = _synthesise(proposal, relative, language, note)
            if taint is None:
                stats.discovery_dropped += 1
                continue
            stats.discovery_confirmed += 1
            snippet = source.splitlines()[line - 1][:400] if line <= len(
                source.splitlines()
            ) else ""
            proposed.append(
                Finding(
                    taint=taint,
                    file=relative,
                    snippet=snippet,
                    provenance="model",
                )
            )

    report.findings.extend(proposed)

    if len(candidates) > len(selected):
        report.warnings.append(
            f"the model read {len(selected)} of {len(candidates)} analysable "
            f"files (cap {limit}); a clean model result covers only those"
        )
    if stats.discovery_dropped:
        report.warnings.append(
            f"{stats.discovery_dropped} model proposal(s) were discarded "
            f"because the code they quoted could not be found at the line "
            f"they named"
        )
    if stats.discovery_truncated_files:
        report.warnings.append(
            f"{stats.discovery_truncated_files} file(s) were sent to the model "
            f"truncated at {MAX_FILE_CHARS} characters"
        )


# -- pass 3: repair -------------------------------------------------------


def _repair_candidates(report: ScanReport) -> list[Finding]:
    """Findings worth paying to patch.

    Not ``gating()``: repair runs in ``--mode engine`` too, and in
    ``--mode llm`` the gate is off entirely. The predicate is spelled out
    here instead -- engine findings, not baselined, source confirmed unless
    the operator opted in, and not already judged not-exploitable, because
    there is no point buying a patch for a flow the triage pass just argued
    was not a vulnerability.
    """
    out = [
        f
        for f in report.findings
        if f.provenance == "engine"
        and not f.baseline_match
        and f.triage_verdict not in ("not_exploitable", "suppressed")
        and (report.include_unresolved or not f.taint.unresolved_source)
    ]
    out.sort(key=lambda f: (_severity_rank(f), f.file, f.taint.sink.line))
    return out


def _diff(relative: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{relative}",
            tofile=f"b/{relative}",
            n=3,
        )
    )


def _repair(
    report: ScanReport,
    root: str,
    client: ClaudeClient,
    stats: PassStats,
    *,
    progress: Callable[[str], None],
    limit: int,
    attempts: int,
) -> None:
    candidates = _repair_candidates(report)
    stats.repair_eligible = len(candidates)
    selected = candidates[:limit]
    if not selected:
        return
    progress(f"repair: proposing patches for {len(selected)} finding(s)")

    for finding in selected:
        source = _read(root, finding.file)
        if source is None:
            continue
        language = language_for(finding.file)
        window = window_for(source, finding.taint, pad=6)
        history: list[dict] = []
        stats.repair_attempted += 1
        record: Optional[dict] = None

        for attempt in range(1, attempts + 1):
            if attempt == 1:
                message = (
                    f"{_describe(finding)}\n\n"
                    f"Replace lines {window.start}-{window.end} of "
                    f"{finding.file}. Return the replacement without the line "
                    f"number prefixes.\n\n{window.numbered()}"
                )
            else:
                message = (
                    "The analyser rejected that patch:\n\n"
                    + "\n".join(f"- {r}" for r in record["reasons"])
                    + "\n\nTry again. The window and the finding are unchanged."
                )
            history.append({"role": "user", "content": message})
            try:
                answer = client.ask(
                    REPAIR_SYSTEM,
                    history,
                    schema=REPAIR_SCHEMA,
                    max_tokens=4000,
                ).json()
            except BudgetExhausted as exc:
                raise _Halt(
                    f"the model budget ran out during repair after "
                    f"{stats.repair_accepted} accepted patch(es) ({exc})"
                ) from exc
            except AgentUnavailable as exc:
                raise _Halt(
                    f"the model layer became unavailable during repair: {exc}"
                ) from exc
            except ModelRefused:
                stats.refusals += 1
                break

            replacement = str(answer.get("replacement", ""))
            history.append(
                {
                    "role": "assistant",
                    "content": f"Proposed replacement:\n{replacement}",
                }
            )
            verdict = verify(
                source, finding.file, finding.taint, window, replacement, language
            )
            record = {
                "accepted": verdict.accepted,
                "attempts": attempt,
                "reasons": verdict.reasons,
                "explanation": str(answer.get("explanation", "")).strip(),
                "notes": str(answer.get("notes", "")).strip(),
                "behaviour_change": bool(answer.get("behaviour_change", False)),
                "window": {"start": window.start, "end": window.end},
                "verified_by": "engine re-scan of the patched file",
                "applied": False,
            }
            if verdict.accepted:
                record["diff"] = _diff(
                    finding.file, source, verdict.patched_source
                )
                # Kept beside the diff because they have different readers:
                # the diff is for a person, the replacement is what a SARIF
                # `fixes` entry needs as inserted content.
                record["replacement"] = replacement
                break

        if record is None:
            continue
        if record["accepted"]:
            stats.repair_accepted += 1
        else:
            stats.repair_rejected += 1
            record.pop("diff", None)
        finding.repair = record


# -- entry point ----------------------------------------------------------


def run_model_passes(
    report: ScanReport,
    *,
    root: str,
    mode: str = "hybrid",
    model: Optional[str] = None,
    budget_usd: float = 1.0,
    cache_dir: Optional[str] = ".securecode-cache",
    triage_suppress: bool = False,
    repair: bool = False,
    progress: Optional[Callable[[str], None]] = None,
    files: Optional[list[str]] = None,
    client: Optional[ClaudeClient] = None,
    transport: Optional[Callable[[dict], Response]] = None,
    max_triage: int = MAX_TRIAGE,
    max_discovery_files: int = MAX_DISCOVERY_FILES,
    max_repair: int = MAX_REPAIR,
    repair_attempts: int = MAX_REPAIR_ATTEMPTS,
) -> dict:
    """Run the model passes ``mode`` and ``repair`` ask for, in place.

    Returns the dictionary also left on ``report.llm``. Everything that can
    go wrong with a model -- no credentials, no package, a refusal, an
    exhausted budget -- ends in a warning on the report and a degraded run,
    never an exception out of here and never a changed exit code.
    """
    say = progress or (lambda _message: None)
    report.mode = mode

    if client is None:
        try:
            client = ClaudeClient(
                model=model,
                budget_usd=budget_usd,
                cache_dir=cache_dir,
                transport=transport,
            )
        except AgentUnavailable as exc:
            report.warnings.append(
                f"the model passes did not run ({exc}); the findings are the "
                f"engine's alone"
            )
            return {}

    stats = PassStats()
    halted: Optional[str] = None
    try:
        if mode == "hybrid":
            _triage(
                report,
                root,
                client,
                stats,
                triage_suppress=triage_suppress,
                progress=say,
                limit=max_triage,
            )
        if mode in ("hybrid", "llm"):
            _discovery(
                report,
                root,
                client,
                stats,
                files=files,
                independent=mode == "llm",
                progress=say,
                limit=max_discovery_files,
            )
        if repair:
            _repair(
                report,
                root,
                client,
                stats,
                progress=say,
                limit=max_repair,
                attempts=repair_attempts,
            )
    except _Halt as exc:
        halted = str(exc)
        report.warnings.append(str(exc))
    except Exception as exc:  # noqa: BLE001
        # The promise at the top of this module is that nothing about a model
        # reaches the exit code. Keeping it here, rather than relying on the
        # CLI's own backstop, means the partial annotations and the measured
        # spend still make it into the report.
        halted = f"{type(exc).__name__}: {exc}"
        report.warnings.append(
            f"the model pass stopped on an unexpected error ({halted}); the "
            f"findings below are the engine's, plus any annotation made "
            f"before it stopped"
        )

    if stats.refusals:
        report.warnings.append(
            f"{stats.refusals} model call(s) were declined by safety "
            f"classifiers; those items carry no model output"
        )
    if mode == "llm":
        report.warnings.append(
            "--mode llm: the gate is disabled. The engine's findings are "
            "still reported, and the model's are an independent arm -- it was "
            "not shown what the engine found."
        )
    if triage_suppress and stats.triage_suppressed:
        report.warnings.append(
            f"{stats.triage_suppressed} finding(s) were removed from the gate "
            f"on a model verdict (--triage-suppress). The findings are still "
            f"in this report with the verdict and the reason."
        )

    usage = client.usage.to_dict()
    usage.update(
        {
            "mode": mode,
            "passes": stats.to_dict(),
            "triage_suppress": triage_suppress,
            "budget_usd": budget_usd,
            "halted": halted,
            "caps": {
                "triage": max_triage,
                "discovery_files": max_discovery_files,
                "repair": max_repair,
                "repair_attempts": repair_attempts,
            },
            "determinism": (
                "model output is cached by request; a rerun replays "
                "identically, a first run may differ. No model output "
                "decides the exit code."
            ),
        }
    )
    report.llm = usage
    say(
        f"model pass done: {usage['calls']} call(s), "
        f"{usage['cached_calls']} from cache"
        + (
            f", ${usage['cost_usd']:.4f}"
            if usage.get("cost_usd") is not None
            else ", cost not priced for this model"
        )
    )
    return usage
