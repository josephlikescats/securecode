"""Baselines: accept today's debt, fail on tomorrow's.

A baseline is the only thing that makes a scanner adoptable on an existing
codebase. It is also the feature that the fingerprint study is *about*: a
baseline is a set of identifiers, and if those identifiers churn under edits
that do not change behaviour, the baseline stops matching and the build
fails for a reformat. The measured churn of this product's own shipped
fingerprint under non-fixing edits is 81.0%, which is why none of the
schemes under study is used here.

What is used is the engine's position-free key (rule, callee, argument
index, enclosing function, source symbol, chain of tainted symbols). It
carries no line, no file path and no offset, so:

* inserting a blank line, a comment or a statement above the sink does not
  move it,
* running a formatter over the file does not move it,
* renaming or moving the file does not move it -- the entry is matched on
  the key, and the recorded path is advisory.

The cost, stated rather than discovered later: the key is not unique. One
tainted variable reaching two sinks of the same callee in the same function
produces two findings with one key, and one baseline entry covers both.
:func:`audit` reports those so a reviewer can see what an entry is covering.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

from src.report.model import Finding

# Bumped when the on-disk shape changes incompatibly, so an old baseline is
# rejected with a clear message instead of silently matching nothing.
FORMAT_VERSION = 1


@dataclass(frozen=True)
class BaselineEntry:
    key: str
    rule_id: str
    #: Where the finding was when the baseline was written. Advisory only:
    #: matching is on the key, so a moved file still matches. Kept because a
    #: baseline a human cannot read is a baseline nobody prunes.
    path: str
    line: int
    severity: str
    note: str = ""

    def to_dict(self) -> dict:
        out = {
            "key": self.key,
            "rule": self.rule_id,
            "path": self.path,
            "line": self.line,
            "severity": self.severity,
        }
        if self.note:
            out["note"] = self.note
        return out


@dataclass
# A set of findings a team has accepted and does not want to fail builds on.
#
# The point of a baseline is adoption: pointing this scanner at an existing
# codebase typically surfaces a backlog nobody can fix that afternoon. Without
# a way to accept it, the tool gets switched off on day one.
class Baseline:
    entries: dict[str, BaselineEntry]
    created_at: str = ""
    source: str = ""

    @classmethod
    def from_findings(
        cls, findings: Iterable[Finding], source: str = ""
    ) -> "Baseline":
        entries: dict[str, BaselineEntry] = {}
        for finding in findings:
            if finding.provenance != "engine":
                # A model's proposal is not an established fact, so it does
                # not get to silence future runs.
                continue
            entries.setdefault(
                finding.key,
                BaselineEntry(
                    key=finding.key,
                    rule_id=finding.taint.rule_id,
                    path=finding.file,
                    line=finding.taint.sink.line,
                    severity=finding.severity,
                ),
            )
        return cls(
            entries=entries,
            created_at=datetime.now(timezone.utc).isoformat(),
            source=source,
        )

    # Matching is by the finding's position-free stable key -- rule, sink
    # callee, argument index, enclosing function, source symbol -- and not by
    # file and line. Reformatting a file therefore does not invalidate the
    # whole baseline, which is the same property the fingerprint study is
    # about.
    def covers(self, finding: Finding) -> Optional[str]:
        entry = self.entries.get(finding.key)
        if entry is None:
            return None
        if entry.path == finding.file:
            return f"{entry.path}:{entry.line}"
        # The key matched but the file did not. Said explicitly, because it
        # is the case where a reviewer wants to know the finding travelled
        # rather than that it is new.
        return f"moved from {entry.path}:{entry.line}"

    def apply(self, findings: Iterable[Finding]) -> int:
        matched = 0
        for finding in findings:
            where = self.covers(finding)
            if where:
                finding.baseline_match = where
                matched += 1
        return matched

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": FORMAT_VERSION,
                "created_at": self.created_at,
                "source": self.source,
                "key_scheme": "securecode.stable_key/v1",
                "key_scheme_note": (
                    "Position-free: rule, sink callee, argument index, "
                    "enclosing function, source symbol and the chain of "
                    "tainted symbols. No line number, no path, no offset. "
                    "Entries are matched on the key alone; path and line are "
                    "advisory, so a moved or reformatted file still matches."
                ),
                "entries": [
                    self.entries[key].to_dict() for key in sorted(self.entries)
                ],
            },
            indent=2,
        )


def load(path: str) -> Baseline:
    """Read a baseline file.

    A malformed or unreadable baseline raises. It must not degrade into an
    empty baseline: that would silently turn every pre-existing finding into
    a build failure, and the operator would blame the scan rather than the
    file.
    """
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or "entries" not in data:
        raise ValueError(f"{path}: not a SecureCode baseline (no 'entries' key)")
    version = data.get("version")
    if version != FORMAT_VERSION:
        raise ValueError(
            f"{path}: baseline format version {version!r}, this build writes "
            f"and reads version {FORMAT_VERSION}"
        )
    entries: dict[str, BaselineEntry] = {}
    for raw in data["entries"]:
        try:
            entry = BaselineEntry(
                key=raw["key"],
                rule_id=raw.get("rule", ""),
                path=raw.get("path", ""),
                line=int(raw.get("line", 0)),
                severity=raw.get("severity", "high"),
                note=raw.get("note", ""),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{path}: malformed baseline entry {raw!r}") from exc
        entries[entry.key] = entry
    return Baseline(
        entries=entries,
        created_at=data.get("created_at", ""),
        source=data.get("source", ""),
    )


def write(baseline: Baseline, path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(baseline.to_json())


# What the baseline actually did: what it matched, which entries are stale
# because the code moved on, and where one entry is covering several findings.
#
# That last case is the known limit of position-free identity: two sinks of
# the same callee in one scope collapse to one key, so accepting one accepts
# the other. It is reported rather than hidden, because a baseline that
# quietly suppresses more than you agreed to is worse than no baseline.
def audit(baseline: Baseline, findings: Iterable[Finding]) -> dict:
    """What the baseline is doing to this run.

    ``stale`` entries matched nothing: either the finding was fixed (prune
    them) or the detector stopped reporting it (a regression in the scanner,
    which is worth knowing). The two are indistinguishable from here, so the
    count is reported without a verdict.
    """
    findings = list(findings)
    by_key: dict[str, int] = {}
    for finding in findings:
        by_key[finding.key] = by_key.get(finding.key, 0) + 1
    matched = {key for key in by_key if key in baseline.entries}
    return {
        "entries": len(baseline.entries),
        "matched": len(matched),
        "stale": sorted(set(baseline.entries) - matched),
        "covering_multiple": {
            key: by_key[key] for key in matched if by_key[key] > 1
        },
    }
