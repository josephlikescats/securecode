"""Whole-program analysis: resolving flows that cross a file boundary.

Until this module existed the engine analysed one file at a time, which
meant it could only find a vulnerability whose source and sink were written
in the same file. Real applications are not written that way. The request
is read in a route module, handed to a service, and the query is built in a
data-access module three imports away, and a single-file analyser reports
nothing at all for it.

The approach is a global fixpoint over function summaries. A summary says
what a function does with each of its parameters -- which ones it returns,
and which ones reach a sink and where. Those already existed per file; what
is new here is that they are published under a program-wide key, so a call
in one module can be resolved against a function defined in another.

```
  round 1   analyse every file with an empty global table
            -> each file publishes summaries for its own functions
  round 2   re-analyse only the files that consulted a key whose summary
            changed; taint now crosses one call boundary
  round n   repeat until no summary changes, or the round cap is reached
```

Three properties this is built to hold, each of which is a way the naive
version goes wrong:

**It terminates.** Mutually recursive modules are normal, so the loop is
bounded by a round cap as well as by convergence. Hitting the cap is
reported, not hidden: a result from a truncated fixpoint is still sound in
what it found, but may have missed a flow that needed one more hop.

**It does not re-analyse what cannot have changed.** Each file records the
global keys it looked up, including the misses. A file is only re-analysed
when one of those keys now resolves differently. Without that, a repository
of 19,000 files is re-parsed from scratch on every round.

**It refuses to guess which module you meant.** `from db import fetch` is
resolved by matching the dotted path against indexed modules, longest match
first. Where two modules in the tree could both answer to `db`, the name is
*ambiguous and is not resolved at all* -- resolving it arbitrarily would
attribute a flow to a function the program never calls. Those refusals are
counted and reported.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Iterable, Optional

from src.analysis.engine import EXTENSIONS, language_for
from src.analysis.ir import ScanOutcome, TaintFinding

#: The fixpoint rarely needs more than this. Three rounds lets taint cross
#: two call boundaries between modules, which covers route -> service ->
#: repository, the shape most web applications are written in.
MAX_ROUNDS = 4

#: Files larger than this are indexed but not re-analysed on later rounds.
MAX_FILE_BYTES = 1_500_000


def module_keys(relative: str) -> list[str]:
    """Every dotted name a file could plausibly be imported as.

    `app/services/db.py` can be written as `app.services.db` from the
    repository root, as `services.db` from inside `app`, or as `db` by a
    sibling. All three are indexed, and the resolver prefers the longest.

    Package `__init__.py` collapses to the package name, because that is
    the name that imports it.
    """
    parts = relative.replace("\\", "/").split("/")
    stem = parts[-1]
    for extension in EXTENSIONS:
        if stem.endswith(extension):
            stem = stem[: -len(extension)]
            break
    parts = parts[:-1] + ([] if stem == "__init__" else [stem])
    parts = [p for p in parts if p and p != "."]
    if not parts:
        return []
    return [".".join(parts[i:]) for i in range(len(parts))]


@dataclass
class ModuleIndex:
    """Dotted names to the file that defines them.

    An entry is dropped when two files claim the same name, which is the
    only honest answer: the scanner does not run the program and does not
    know which one `sys.path` would have won.
    """

    #: unambiguous dotted name -> canonical module name (its longest key)
    names: dict[str, str] = field(default_factory=dict)
    #: canonical module name -> file, relative to the root
    files: dict[str, str] = field(default_factory=dict)
    #: names seen more than once, and therefore refused
    ambiguous: set[str] = field(default_factory=set)

    @classmethod
    def build(cls, relatives: Iterable[str]) -> "ModuleIndex":
        index = cls()
        claims: dict[str, set[str]] = {}
        for relative in relatives:
            keys = module_keys(relative)
            if not keys:
                continue
            canonical = keys[0]
            index.files[canonical] = relative
            for key in keys:
                claims.setdefault(key, set()).add(canonical)
        for key, owners in claims.items():
            if len(owners) == 1:
                index.names[key] = next(iter(owners))
            else:
                index.ambiguous.add(key)
        return index

    def resolve(self, dotted: str) -> Optional[tuple[str, str]]:
        """Split a dotted path into (module, symbol), longest module first.

        Returns None when no prefix names a module, and also when the only
        prefix that would match is ambiguous.
        """
        parts = dotted.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            prefix = ".".join(parts[:cut])
            if prefix in self.ambiguous:
                return None
            canonical = self.names.get(prefix)
            if canonical is not None:
                return canonical, ".".join(parts[cut:])
        return None


@dataclass
class ProgramIndex:
    """The global summary table, and what the resolver could not do."""

    modules: ModuleIndex
    #: "module.qualname" -> Summary, as published by whichever file defines it
    summaries: dict = field(default_factory=dict)
    resolved_calls: int = 0
    ambiguous_calls: int = 0
    unresolved_calls: int = 0

    def key_for(self, dotted: str) -> Optional[str]:
        """The global key `dotted` names, or None if it names no module."""
        target = self.modules.resolve(dotted)
        return None if target is None else f"{target[0]}.{target[1]}"

    def lookup(self, dotted: str) -> tuple[Optional[str], Optional[object]]:
        """Resolve `dotted` and return (global key, summary).

        The key comes back even when there is no summary for it yet, because
        a caller analysed in round 1 must be re-analysed in round 2 once the
        callee it asked about has published one. Recording only hits would
        make the worklist miss exactly the files the fixpoint exists for.
        """
        target = self.modules.resolve(dotted)
        if target is None:
            if dotted.split(".")[0] in self.modules.ambiguous:
                self.ambiguous_calls += 1
            else:
                self.unresolved_calls += 1
            return None, None
        key = f"{target[0]}.{target[1]}"
        found = self.summaries.get(key)
        if found is not None:
            self.resolved_calls += 1
        return key, found


@dataclass
class ProgramScan:
    """Outcomes plus what the whole-program pass managed to do."""

    root: str
    outcomes: list[ScanOutcome]
    rounds: int = 1
    converged: bool = True
    cross_module_findings: int = 0
    modules_indexed: int = 0
    ambiguous_module_names: int = 0
    resolved_calls: int = 0

    @property
    def findings(self) -> list[TaintFinding]:
        return [f for o in self.outcomes for f in o.findings if f.is_reported]

    def notes(self) -> list[str]:
        """Warnings for the report. Says what the pass could not finish."""
        out: list[str] = []
        if not self.converged:
            out.append(
                f"whole-program analysis stopped at the {self.rounds}-round cap "
                f"before summaries settled; a flow needing another call hop may "
                f"be missing"
            )
        if self.ambiguous_module_names:
            out.append(
                f"{self.ambiguous_module_names} module name(s) are claimed by "
                f"more than one file, so calls through them were not resolved "
                f"across files rather than guessed"
            )
        return out


def _program_dedupe(findings: list[TaintFinding]) -> list[TaintFinding]:
    """Collapse duplicates across the whole program.

    The per-file deduplication keys on line and column, which is safe inside
    one file and wrong across several. Here the file is part of the key.

    The shadowing rule is the one that matters: once a flow is confirmed
    from a real caller, the low-confidence `unresolved_source` finding that
    the callee's own file emitted for the same sink is dropped. That finding
    existed only to cover the case where the caller was not visible, and
    whole-program analysis is exactly what makes it visible.
    """
    confirmed = {
        (f.rule_id, f.sink.file, f.sink.line, f.sink.col)
        for f in findings
        if not f.unresolved_source
    }
    seen: dict[tuple, TaintFinding] = {}
    for finding in findings:
        sink_key = (finding.rule_id, finding.sink.file, finding.sink.line, finding.sink.col)
        if finding.unresolved_source and sink_key in confirmed:
            continue
        key = sink_key + (
            finding.source.file if finding.source else "",
            finding.source.line if finding.source else -1,
            finding.source_symbol,
        )
        existing = seen.get(key)
        if existing is None or len(finding.flow) < len(existing.flow):
            seen[key] = finding
    return sorted(seen.values(), key=lambda f: (f.sink.file, f.sink.line, f.rule_id))


def _actionable(summary) -> bool:
    """Can this summary change what a caller reports?

    Only two things about a callee matter at a call site: that it carries a
    parameter to a sink, and that it gives a parameter back. Everything else
    a summary records is invisible from outside.
    """
    if summary is None:
        return False
    return bool(getattr(summary, "param_sinks", None)) or bool(
        getattr(summary, "returns_params", None)
    )


def _read(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def scan_program(
    root: str,
    files: Optional[Iterable[str]] = None,
    *,
    max_rounds: int = MAX_ROUNDS,
) -> ProgramScan:
    """Analyse a set of files as one program.

    `files` are absolute paths; when omitted the tree under `root` is
    walked. Languages without a whole-program analyzer are scanned per file
    exactly as before, so adding one never removes coverage.
    """
    from src.analysis.engine import iter_source_files, scan_file
    from src.analysis.languages.python_adapter import PythonAnalyzer

    paths = sorted(files) if files is not None else sorted(iter_source_files(root))
    relative_of: dict[str, str] = {
        path: os.path.relpath(path, root).replace("\\", "/") for path in paths
    }

    python = [p for p in paths if language_for(p) == "python"]
    others = [p for p in paths if language_for(p) != "python"]

    # Everything the whole-program pass does not cover still gets its
    # single-file scan. A language is added to the fixpoint, never gated
    # behind it.
    outcomes: list[ScanOutcome] = [scan_file(path, root) for path in others]

    index = ModuleIndex.build(relative_of[p] for p in python)
    program = ProgramIndex(modules=index)

    sources: dict[str, str] = {}
    for path in python:
        text = _read(path)
        if text is not None:
            sources[path] = text

    per_file: dict[str, ScanOutcome] = {}
    consulted: dict[str, set[str]] = {}
    pending = list(python)
    rounds = 0
    converged = False

    for round_index in range(max_rounds):
        rounds = round_index + 1
        changed: set[str] = set()
        for path in pending:
            relative = relative_of[path]
            source = sources.get(path)
            if source is None:
                per_file[path] = scan_file(path, root)
                continue
            module = module_keys(relative)[0] if module_keys(relative) else ""
            analyzer = PythonAnalyzer(program=program, module=module)
            outcome = analyzer.scan(source, relative)
            per_file[path] = outcome
            consulted[path] = set(getattr(analyzer, "consulted", set()))
            for qualname, summary in getattr(analyzer, "summaries", {}).items():
                key = f"{module}.{qualname}" if module else qualname
                previous = program.summaries.get(key)
                if previous == summary:
                    continue
                program.summaries[key] = summary
                # Only a summary that can change a caller's result is worth
                # re-analysing callers for. A function that neither returns a
                # parameter nor takes one to a sink contributes nothing at a
                # call site, and on a real repository those are 99% of them:
                # measured on ckan, 5,568 summaries changed in the first round
                # and 43 of them were actionable. Without this the second
                # round re-reads half the tree to learn nothing.
                if _actionable(summary) or _actionable(previous):
                    changed.add(key)

        if not changed:
            converged = True
            break

        # Only the files that asked about something that moved. `consulted`
        # holds resolved global keys, including the ones that had no summary
        # at the time, so a caller is picked up as soon as its callee
        # publishes one.
        pending = [path for path in python if consulted.get(path, set()) & changed]
        if not pending:
            converged = True
            break
    else:
        converged = not pending

    outcomes.extend(per_file[path] for path in python if path in per_file)

    # Deduplicate program-wide, then put the survivors back on their files.
    everything = [f for outcome in outcomes for f in outcome.findings]
    kept = set(map(id, _program_dedupe(everything)))
    cross = 0
    for outcome in outcomes:
        outcome.findings = [f for f in outcome.findings if id(f) in kept]
        cross += sum(
            1
            for f in outcome.findings
            if f.is_reported and f.source.file != f.sink.file
        )

    return ProgramScan(
        root=root,
        outcomes=outcomes,
        rounds=rounds,
        converged=converged,
        cross_module_findings=cross,
        modules_indexed=len(index.files),
        ambiguous_module_names=len(index.ambiguous),
        resolved_calls=program.resolved_calls,
    )
