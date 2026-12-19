"""`securecode` -- scan from a terminal or a pipeline.

Design rules, in priority order:

1. **The engine path never needs a network or a key.** The default mode is
   deterministic static analysis. A pipeline that cannot reach the Claude
   API still gets its gate, and the model layer is strictly additive.
2. **The exit code has one meaning.** 0: nothing at or above the threshold.
   1: something is. 2: the scan could not be performed. A scan that failed
   must never look like a scan that passed, which is why a bad baseline, an
   unresolvable git ref and an unwritable output file are all exit 2.
3. **Say what was not done.** Parse errors, a restricted diff scope, an
   exhausted model budget and skipped languages are all printed and are all
   in the machine-readable reports. "No findings" and "no findings in the
   four files I could read" are different claims.
4. **The model never fails a build on its own.** An LLM-proposed finding is
   advisory. Suppressing an engine finding on a model's verdict requires
   --triage-suppress, which is off by default and recorded in the report.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional

from src.report import baseline as baseline_mod
from src.report import gitlab, junit, sarif, table
from src.report.model import ScanReport
from src.scan import SelectionError, run_scan, select_files

VERSION = "0.1.0"

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

FORMATS = ("table", "json", "sarif", "junit", "gitlab")
SEVERITIES = ("critical", "high", "medium", "low", "none")
MODES = ("engine", "hybrid", "llm")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securecode",
        description=(
            "Taint-analysis security scanner for Python and JavaScript/"
            "TypeScript, with an optional Claude-backed triage and repair "
            "layer. Built for pipelines: SARIF/JUnit/GitLab reports, a "
            "baseline that survives reformatting, and diff-scoped scans."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "exit codes\n"
            "  0  nothing at or above --fail-on\n"
            "  1  findings at or above --fail-on\n"
            "  2  the scan could not be performed\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"securecode {VERSION}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser(
        "scan",
        help="scan paths and report findings",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument(
        "paths", nargs="*", default=None,
        help="files or directories to scan (default: the current directory)",
    )
    scan.add_argument(
        "--format", "-f", choices=FORMATS, default="table",
        help="report format (default: table)",
    )
    scan.add_argument(
        "--output", "-o", default=None,
        help="write the report here instead of stdout",
    )
    scan.add_argument(
        "--fail-on", choices=SEVERITIES, default="high",
        help="lowest severity that fails the build (default: high)",
    )
    scan.add_argument(
        "--diff-base", default=None, metavar="REF",
        help=(
            "scan only files changed since the fork point with REF "
            "(e.g. origin/main). A clean result then means clean in the "
            "changed files, and the report says so."
        ),
    )
    scan.add_argument(
        "--baseline", default=None, metavar="FILE",
        help="treat findings in FILE as pre-existing and do not fail on them",
    )
    scan.add_argument(
        "--write-baseline", default=None, metavar="FILE",
        help="write the current findings to FILE as a baseline and exit 0",
    )
    scan.add_argument(
        "--baseline-audit", action="store_true",
        help="report what the baseline matched, what is stale, and what one "
             "entry is covering more than one finding",
    )
    scan.add_argument(
        "--no-whole-program", action="store_true",
        help=(
            "analyse each file on its own. Faster, and the only mode that "
            "makes sense for a single file, but a flow whose source and sink "
            "are in different modules cannot be found at all."
        ),
    )
    scan.add_argument(
        "--include-unresolved", action="store_true",
        help=(
            "let findings whose source is a function parameter with no "
            "visible caller fail the build. They are real but unconfirmed "
            "and are reported either way."
        ),
    )
    scan.add_argument(
        "--mode", choices=MODES, default="engine",
        help=(
            "engine: taint analysis only, no network (default). "
            "hybrid: engine findings plus model triage and gap discovery. "
            "llm: the model pass only, for comparison -- never gates."
        ),
    )
    scan.add_argument(
        "--model", default=None,
        help="Claude model id for the model passes (default: claude-opus-5-5)",
    )
    scan.add_argument(
        "--triage-suppress", action="store_true",
        help=(
            "allow a model verdict of not-exploitable to drop a finding out "
            "of the gate. Off by default: a model's opinion does not get to "
            "silence a static analysis result unless you ask for it."
        ),
    )
    scan.add_argument(
        "--repair", action="store_true",
        help=(
            "ask the model to propose a patch for each gating finding and "
            "verify it with the engine. A patch is only reported when the "
            "engine confirms the finding is gone, the file still parses and "
            "no new findings appeared."
        ),
    )
    scan.add_argument(
        "--budget-usd", type=float, default=1.0, metavar="USD",
        help="stop the model passes once measured spend reaches this (default: 1.0)",
    )
    scan.add_argument(
        "--cache-dir", default=None, metavar="DIR",
        help=(
            "where to cache model responses (default: .securecode-cache). "
            "A cached response makes a rerun free and deterministic."
        ),
    )
    scan.add_argument(
        "--no-cache", action="store_true", help="ignore and do not write the model cache",
    )
    scan.add_argument(
        "--quiet", "-q", action="store_true", help="only write the report, no progress",
    )
    scan.add_argument(
        "--exit-zero", action="store_true",
        help="always exit 0 when the scan completed, whatever it found",
    )

    rules = sub.add_parser("rules", help="list the rule catalogue")
    rules.add_argument("--format", choices=("table", "json"), default="table")
    rules.add_argument("--language", default=None, help="filter by language")

    return parser


def _write(text: str, destination: Optional[str]) -> None:
    if destination is None:
        sys.stdout.write(text)
        return
    parent = os.path.dirname(os.path.abspath(destination))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(destination, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _render(report: ScanReport, fmt: str, threshold: str) -> str:
    if fmt == "table":
        return table.render(report, threshold)
    if fmt == "json":
        import json

        return json.dumps(report.to_dict(), indent=2) + "\n"
    if fmt == "sarif":
        return sarif.render(report) + "\n"
    if fmt == "junit":
        return junit.render(report)
    if fmt == "gitlab":
        return gitlab.render(report) + "\n"
    raise ValueError(f"unknown format {fmt!r}")


def _progress(enabled: bool, message: str) -> None:
    if enabled:
        sys.stderr.write(message + "\n")
        sys.stderr.flush()


def cmd_scan(args: argparse.Namespace) -> int:
    # The whole product in one function: choose files, analyse them, apply the
    # accepted backlog, write a report, decide an exit code. Everything above
    # produces information; this is where it becomes a DECISION, which is the
    # only thing a CI system reacts to. Read it from the bottom up: the last
    # three lines are the gate.
    verbose = not args.quiet
    command_line = "securecode " + " ".join(sys.argv[1:])

    # File selection, and the only place --diff-base takes effect. On a pull
    # request this narrows the scan to files changed since the fork point, so
    # a developer is answerable for what they touched and not for the backlog
    # they inherited. `notes` records how the scope was decided, and travels
    # into the report so a clean result always says what it was clean over.
    try:
        files, root, notes = select_files(args.paths or [os.getcwd()], args.diff_base)
    except SelectionError as exc:
        sys.stderr.write(f"securecode: {exc}\n")
        return EXIT_ERROR

    # A diff-scoped scan with nothing to scan is a pass, not an error: no
    # analysable file changed. Saying so out loud stops it being read as a
    # scanner that silently did nothing.
    if args.diff_base and not files:
        _progress(
            verbose,
            f"securecode: no analysable files changed since {args.diff_base}",
        )

    _progress(verbose, f"securecode: scanning {len(files)} file(s)")
    report = run_scan(
        files,
        root,
        include_unresolved=args.include_unresolved,
        diff_base=args.diff_base,
        notes=notes,
        command_line=command_line,
        tool_version=VERSION,
        whole_program=not args.no_whole_program,
    )

    if args.mode != "engine" or args.repair:
        # Imported here so that the engine path never pays for the model
        # layer -- including when the anthropic package is not installed.
        from src.agent.pipeline import run_model_passes

        try:
            run_model_passes(
                report,
                root=root,
                # The selection, not the report: a report carries the files
                # that produced a finding, and the discovery pass is for the
                # classes the catalogue cannot see, which are mostly in the
                # files that produced nothing.
                files=files,
                mode=args.mode,
                model=args.model,
                budget_usd=args.budget_usd,
                cache_dir=None if args.no_cache else (args.cache_dir or ".securecode-cache"),
                triage_suppress=args.triage_suppress,
                repair=args.repair,
                progress=lambda m: _progress(verbose, f"securecode: {m}"),
            )
        except Exception as exc:  # noqa: BLE001 - the gate must survive this
            # A model failure degrades the run to the engine result rather
            # than failing the pipeline. The warning travels in every report
            # format, so the degradation is never silent.
            report.warnings.append(
                f"model pass did not complete ({type(exc).__name__}: {exc}); "
                f"the findings below are the engine's alone"
            )

    # The baseline is how a team adopts this on an existing codebase without
    # 400 failures on day one. Entries match on a position-free stable key, so
    # reformatting a file does not make the whole baseline go stale.
    if args.baseline:
        try:
            loaded = baseline_mod.load(args.baseline)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"securecode: {exc}\n")
            return EXIT_ERROR
        matched = loaded.apply(report.findings)
        _progress(verbose, f"securecode: baseline covered {matched} finding(s)")
        # --baseline-audit reports what the baseline matched, what has gone
        # stale, and where one entry is covering more than one finding. That
        # last case is a known limit of position-free identity: two sinks of
        # the same callee in one scope collapse to the same key.
        if args.baseline_audit:
            detail = baseline_mod.audit(loaded, report.findings)
            report.warnings.append(
                f"baseline audit: {detail['matched']}/{detail['entries']} entries "
                f"matched, {len(detail['stale'])} stale"
            )
            for key, count in detail["covering_multiple"].items():
                report.warnings.append(
                    f"baseline entry {key} covers {count} findings that share "
                    f"one position-free identity"
                )

    # Writing a baseline is an administrative action, not an inspection, so
    # the run always exits 0 afterwards even if findings were present.
    if args.write_baseline:
        new_baseline = baseline_mod.Baseline.from_findings(
            report.findings, source=command_line
        )
        try:
            baseline_mod.write(new_baseline, args.write_baseline)
        except OSError as exc:
            sys.stderr.write(f"securecode: cannot write baseline: {exc}\n")
            return EXIT_ERROR
        _progress(
            verbose,
            f"securecode: wrote {len(new_baseline.entries)} entries to "
            f"{args.write_baseline}",
        )

    # Render in the requested format (table, json, sarif, junit, gitlab) and
    # write it before the gate decides, so evidence exists even on a failure.
    try:
        _write(_render(report, args.format, args.fail_on), args.output)
    except OSError as exc:
        sys.stderr.write(f"securecode: cannot write report: {exc}\n")
        return EXIT_ERROR

    # THE GATE. Three ways out, and the order matters.
    #   - writing a baseline is bookkeeping, so it never fails a build
    #   - --exit-zero is for a reporting-only job that must not block
    #   - otherwise report.gating() decides: anything at or above --fail-on
    #     that is not baselined and not an unconfirmed-source finding.
    # EXIT_ERROR (2) is returned earlier and is deliberately distinct from 0:
    # "the scan could not run" must never be mistaken for "the code is clean".
    if args.write_baseline:
        return EXIT_OK
    if args.exit_zero:
        return EXIT_OK
    return EXIT_FINDINGS if report.gating(args.fail_on) else EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    # Prints the catalogue. Worth running in front of an examiner who asks
    # what the scanner can find: 29 sink rules across 11 CWE classes, and the
    # answer to "what are its limits" is the length of this list.
    from src.analysis.rules import RULESETS

    # A rule id can appear in more than one language's ruleset, so it is
    # de-duplicated by id and attributed to the first language that claims it.
    seen = {}
    for language, ruleset in RULESETS.items():
        if args.language and language != args.language:
            continue
        for rule in ruleset.sinks:
            seen.setdefault(rule.id, (language, rule))

    if args.format == "json":
        import json

        payload = [
            {
                "id": rule.id,
                "language": language,
                "cwe": rule.cwe,
                "category": rule.category,
                "severity": rule.severity.value,
                "title": rule.title,
                "invariant": rule.invariant,
                "patterns": list(rule.patterns),
                "argument_indices": list(rule.arg_indices),
                "requires_option": list(rule.requires_kwarg),
                "safe_option": list(rule.safe_kwarg),
            }
            for rule_id, (language, rule) in sorted(seen.items())
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return EXIT_OK

    sys.stdout.write(f"{'rule':<20} {'cwe':<10} {'severity':<9} title\n")
    for rule_id, (language, rule) in sorted(seen.items()):
        sys.stdout.write(
            f"{rule.id:<20} {rule.cwe:<10} {rule.severity.value:<9} {rule.title}\n"
        )
    sys.stdout.write(f"\n{len(seen)} sink rules\n")
    return EXIT_OK


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "rules":
        return cmd_rules(args)
    parser.print_help()
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
