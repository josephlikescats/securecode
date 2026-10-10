"""The engine used as an oracle over model proposals.

This is the part that makes the model layer safe to ship. A language model
asked to fix a vulnerability will produce something that looks like a fix
every time, and looking like a fix is worth nothing. Here, a proposal is
only ever *reported* after the deterministic analyser has re-read the
patched file and confirmed four things:

1. the file still parses,
2. the finding being repaired is gone,
3. no new finding appeared,
4. every other finding in the file is unchanged.

Plus one guard that is not about security at all: a patch must not fix a
finding by deleting the code. A model that removes the enclosing function
passes 1-4 trivially. The guard is crude on purpose -- the enclosing
function's name must still appear, and the patched region must not have lost
most of its lines -- and it is a check on a proposal, not a judgement about
correctness. Whatever survives is still a proposal for a human to read: the
scanner never writes to a working tree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from src.analysis.engine import scan_source
from src.analysis.ir import TaintFinding


@dataclass
class Window:
    """A line range offered to the model, 1-indexed and inclusive."""

    start: int
    end: int
    text: str

    def numbered(self) -> str:
        lines = self.text.splitlines()
        width = len(str(self.start + len(lines)))
        return "\n".join(
            f"{self.start + i:>{width}} | {line}" for i, line in enumerate(lines)
        )


@dataclass
class Verdict:
    """What the engine says about a proposed patch."""

    accepted: bool
    reasons: list[str] = field(default_factory=list)
    patched_source: str = ""
    remaining_keys: list[str] = field(default_factory=list)
    new_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "reasons": self.reasons,
            "new_findings": self.new_keys,
        }


def window_for(source: str, finding: TaintFinding, pad: int = 6) -> Window:
    """The region a repair may rewrite.

    Spans source to sink so the model can fix the flow at either end -- a
    path traversal is often better fixed where the value enters than at the
    call -- with a few lines of context either side for imports and guards.
    """
    lines = source.splitlines()
    first = min(finding.source.line, finding.sink.line)
    last = max(finding.source.line, finding.sink.line)
    start = max(1, first - pad)
    end = min(len(lines), last + pad)
    return Window(start=start, end=end, text="\n".join(lines[start - 1 : end]))


def splice(source: str, window: Window, replacement: str) -> str:
    """Put ``replacement`` in place of ``window`` in ``source``.

    Line endings are taken from the original file, not from the model's
    reply: a patch that silently converts a file to CRLF would churn every
    line in the diff and bury the actual change.
    """
    newline = "\r\n" if "\r\n" in source else "\n"
    lines = source.split(newline)
    body = replacement.replace("\r\n", "\n").split("\n")
    patched = lines[: window.start - 1] + body + lines[window.end :]
    return newline.join(patched)


def _keys(findings: list[TaintFinding]) -> set[str]:
    return {f.stable_key() for f in findings if f.is_reported}


def _substantive_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


def verify(
    original_source: str,
    path: str,
    finding: TaintFinding,
    window: Window,
    replacement: str,
    language: Optional[str] = None,
) -> Verdict:
    """Apply a proposed replacement and ask the engine what happened."""
    reasons: list[str] = []

    if not replacement.strip():
        return Verdict(False, ["the proposed replacement is empty"])

    patched = splice(original_source, window, replacement)

    before = scan_source(original_source, path, language)
    after = scan_source(patched, path, language)

    if after.error or not after.parse_ok:
        return Verdict(
            False,
            [f"the patched file does not parse: {after.error or 'parse failed'}"],
            patched_source=patched,
        )

    target = finding.stable_key()
    before_keys = _keys(before.findings)
    after_keys = _keys(after.findings)

    if target in after_keys:
        reasons.append("the finding is still reported after the patch")

    new_keys = sorted(after_keys - before_keys)
    if new_keys:
        reasons.append(
            f"the patch introduced {len(new_keys)} finding(s) that were not "
            f"there before"
        )

    lost = sorted((before_keys - {target}) - after_keys)
    if lost:
        # Not an error in itself -- one edit can close two flows -- but it
        # must be reported, because the usual cause is that the patch
        # removed code rather than fixing it.
        reasons.append(
            f"{len(lost)} unrelated finding(s) also stopped being reported; "
            f"check the patch did not delete code"
        )

    function = finding.sink.function
    if function and function not in patched:
        reasons.append(
            f"the enclosing function `{function}` no longer appears in the "
            f"file, so the finding may have been removed rather than fixed"
        )

    original_lines = _substantive_lines(window.text)
    patched_lines = _substantive_lines(replacement)
    if original_lines and patched_lines * 2 < original_lines:
        reasons.append(
            f"the patched region lost more than half its lines "
            f"({original_lines} -> {patched_lines}); a fix by deletion is not "
            f"a fix"
        )

    accepted = target not in after_keys and not new_keys and not lost and not any(
        r.startswith("the enclosing function") or r.startswith("the patched region")
        for r in reasons
    )
    if accepted and not reasons:
        reasons.append(
            "the engine re-scanned the patched file: the flow is gone, the "
            "file parses, and no other finding changed"
        )
    return Verdict(
        accepted=accepted,
        reasons=reasons,
        patched_source=patched,
        remaining_keys=sorted(after_keys),
        new_keys=new_keys,
    )


def confirm_proposed_finding(
    source: str, path: str, line: int, needle: str
) -> tuple[bool, str]:
    """Check a model-proposed finding against the file it names.

    The model layer's discovery pass may only report what can be located in
    the source. This does not validate the *claim* -- no static check can
    confirm an exploit -- it validates that the claim refers to real code at
    the line given. A proposal that cannot be located is dropped, because a
    finding at a line that does not contain what the report says it contains
    is indistinguishable from an invention.
    """
    lines = source.splitlines()
    if not (1 <= line <= len(lines)):
        return False, f"line {line} is outside the file ({len(lines)} lines)"
    text = lines[line - 1]
    if needle and needle.strip() and needle.strip()[:40] not in text:
        for offset in (-2, -1, 1, 2):
            probe = line + offset
            if 1 <= probe <= len(lines) and needle.strip()[:40] in lines[probe - 1]:
                return True, f"located {offset:+d} line(s) from the reported line"
        return False, (
            f"line {line} does not contain the reported code "
            f"({needle.strip()[:40]!r})"
        )
    return True, "located at the reported line"
