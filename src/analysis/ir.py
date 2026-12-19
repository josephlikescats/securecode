"""Language-neutral intermediate representation for taint findings.

Every field the fingerprint contract consumes is produced here, by analysis,
not by templating. Two location families are deliberately kept side by side:

* ``file`` + ``line`` -- the absolute coordinates the shipped ``af_`` contract
  hashes today. Unstable under any edit that shifts lines.
* ``function`` + ``offset_in_function`` + ``function_body_hash`` -- the
  relocatable coordinates proposed as the repair (BRIEF task 11).

Carrying both lets the study recompute either contract from one scan instead
of rescanning per scheme.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional

from src.analysis.normalise import normalise_source as _normalise_tokens
from src.analysis.normalise import structural_source


# The closed vocabulary of a data flow. When the scanner prints
# "source -> assign -> concat -> sink", these are those words.
#
# Inheriting from str as well as Enum means a StepKind serialises straight to
# JSON and compares equal to its own name, so reports need no conversion.
class StepKind(str, Enum):
    """Normalised flow-step kinds.

    The names are the vocabulary of the repaired contract: a step is recorded
    by *kind*, never by line number, so relocating code cannot change the
    step sequence.
    """

    SOURCE = "source"
    ASSIGN = "assign"
    CONCAT = "concat"
    FORMAT = "format"
    INDEX = "index"
    ATTRIBUTE = "attribute"
    CALL_RETURN = "call_return"
    ARG_PASS = "arg_pass"
    SINK = "sink"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# frozen=True makes a Location immutable, so a location recorded by the
# analyser can be shared freely between findings and flow steps without any
# risk of one mutating another's position.
@dataclass(frozen=True)
class Location:
    """A point in source, in both absolute and function-relative coordinates."""

    file: str
    line: int
    col: int
    end_line: Optional[int] = None
    end_col: Optional[int] = None

    # Function-relative coordinates. ``function`` is None at module scope.
    function: Optional[str] = None
    offset_in_function: Optional[int] = None
    function_body_hash: Optional[str] = None

    def absolute(self) -> dict:
        """The coordinate pair the shipped contract hashes."""
        return {"file": self.file, "line": self.line}

    def relocatable(self) -> dict:
        """The coordinate pair the proposed contract hashes."""
        return {
            "function": self.function,
            "offset": self.offset_in_function,
            "body": self.function_body_hash,
        }

    def __str__(self) -> str:
        return f"{self.file}:{self.line}:{self.col}"


# One hop the untrusted value took. A finding is a list of these, and the
# list is what makes a finding reviewable instead of an assertion.
@dataclass(frozen=True)
class FlowStep:
    """One propagation step from source to sink.

    ``kind`` and ``symbol`` are the normalised payload. ``location`` is carried
    for reporting and for the original contract, but the repaired contract
    reads only ``kind``.
    """

    kind: StepKind
    symbol: str
    location: Location
    detail: str = ""

    def normalised(self) -> dict:
        """Line-free representation, for the repaired contract."""
        return {"kind": self.kind.value, "symbol": self.symbol}


# The complete story of one vulnerability: where untrusted input entered,
# every step it took, where it arrived, which argument of which call, and
# what must hold for the code to be safe.
#
# Not frozen, unlike Location and FlowStep: the gate and the baseline both
# annotate a finding after it is produced.
@dataclass
class TaintFinding:
    """A vulnerability with a real, analysed source and sink.

    Unlike the contract this replaces, ``source`` and ``sink`` are distinct
    analysed points and ``flow`` is a derived sequence, not a template.
    """

    rule_id: str
    cwe: str
    category: str
    severity: Severity
    title: str
    source: Location
    sink: Location
    flow: list[FlowStep]
    sink_callee: str
    sink_arg_index: int
    source_symbol: str
    language: str
    invariant: str
    confidence: float = 1.0
    sanitizers_seen: list[str] = field(default_factory=list)
    # True when the flow starts at a function parameter whose caller is not
    # visible in this file. Such a finding is real but unconfirmed: the entry
    # point may or may not be attacker-reachable. Reported at reduced
    # confidence and never conflated with a confirmed source.
    unresolved_source: bool = False
    # Set when a sanitizer fully neutralises the path; such findings are not
    # reported, but are retained so the harness can tell "fixed" from "lost".
    suppressed_by: Optional[str] = None

    @property
    def is_reported(self) -> bool:
        return self.suppressed_by is None

    # The flow reduced to its step kinds, with symbols and lines dropped.
    # This is the form the proposed fingerprint repair hashes, and the form
    # printed in the one-line summary on a report row.
    def flow_kinds(self) -> list[str]:
        return [s.kind.value for s in self.flow]

    def stable_key(self) -> str:
        """Identity used by the harness to match a finding across an edit.

        Deliberately *not* a fingerprint under study: it is the ground-truth
        correspondence used to decide whether a finding survived a transform.
        Built from the rule, the sink callee, the enclosing function, the
        source symbol and the symbol chain along the flow -- never from a
        file path or a line number.

        The flow chain is load-bearing, not decoration. Without it two
        distinct findings in one file can share an identity: a module-level
        file whose sinks are both ``open(arg 0)`` tainted from
        ``os.environ`` collapses to one key, because every other component
        is identical and the only difference left is position -- which this
        key must exclude by construction. The chain restores the
        distinction using the tainted symbols themselves, which no
        transformation in the study renames.
        """
        parts = [
            self.rule_id,
            self.sink_callee,
            str(self.sink_arg_index),
            self.sink.function or "<module>",
            self.source_symbol,
            ">".join(f"{s.kind.value}:{s.symbol}" for s in self.flow),
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        out = asdict(self)
        out["severity"] = self.severity.value
        out["flow"] = [
            {
                "kind": s.kind.value,
                "symbol": s.symbol,
                "detail": s.detail,
                "file": s.location.file,
                "line": s.location.line,
            }
            for s in self.flow
        ]
        out["is_reported"] = self.is_reported
        out["stable_key"] = self.stable_key()
        return out


@dataclass
class ScanOutcome:
    """Result of scanning one file, including why nothing was produced."""

    file: str
    language: str
    findings: list[TaintFinding]
    parse_ok: bool = True
    error: Optional[str] = None
    functions_seen: int = 0
    lines: int = 0


def normalise_source(text: str, language: str) -> str:
    """Strip formatting-only variation from a code region.

    Delegates to the token-level normaliser: see ``src/analysis/normalise.py``
    for why this is defined on tokens rather than on text.
    """
    return _normalise_tokens(text, language)


# A short digest of a code region after normalisation, so two formattings
# of the same function hash identically. Truncated to 16 hex characters:
# collision risk is irrelevant here because this identifies a region within
# one file, not a document in a global namespace.
def body_hash(text: str, language: str) -> str:
    """Digest of a code region, invariant to everything a formatter does.

    Prefers the *parse-shaped* rendering: an AST or parse tree records neither
    whitespace, comments, quote style, trailing commas nor redundant
    parentheses, so none of them can reach the digest. The flat token stream
    is the fallback for a region that will not parse on its own -- it survives
    most formatting but not parenthesis changes, which was measured as the
    dominant residual churn under T3.
    """
    shaped = structural_source(text, language)
    if shaped is None:
        shaped = normalise_source(text, language)
    return hashlib.sha256(shaped.encode()).hexdigest()[:16]


# SHA-256 over canonical JSON: keys sorted, no insignificant whitespace.
# Sorting is what makes the digest independent of dict insertion order, so
# the same contract always produces the same identifier.
def canonical_digest(payload: dict) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
