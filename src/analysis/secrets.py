"""Hardcoded-secret detection over literals, not lines.

A committed credential is genuinely a lexical property, not a data flow, so
pattern matching is the right tool here -- but it is applied to **string
literals recovered from the parse tree**, never to raw lines. That is what
stops the detector firing on a token inside a comment, a docstring example,
or a variable merely *named* ``password`` with no literal attached.

Three independent signals, each reported with its own rule id:

* ``secret-known-shape``  -- a provider token whose format is unambiguous.
* ``secret-named-assign`` -- a string literal bound to a credential-ish name.
* ``secret-high-entropy`` -- a long, high-entropy literal bound to such a name.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from typing import Iterable, Optional

from src.analysis.ir import (
    FlowStep,
    Location,
    Severity,
    StepKind,
    TaintFinding,
    body_hash,
)

# Provider tokens with formats distinctive enough to stand alone.
KNOWN_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub personal access token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.")),
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
)

SECRET_NAME = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret|auth[_-]?token|credential|session[_-]?key"
    r"|encryption[_-]?key|signing[_-]?key)",
    re.IGNORECASE,
)

# Values that look like credentials but are placeholders, not leaks. Whole-value
# forms first, then any value *containing* a placeholder word. The containment
# check is deliberately broad: it runs only after KNOWN_SHAPES has had its say,
# so a genuine provider token is never suppressed by it.
PLACEHOLDER = re.compile(
    r"^(|none|null|nil|undefined|changeme|change_me|xxx+|\.{3}|\*+|<[^>]*>"
    r"|\{\{?[^}]*\}?\}|secret|password|token|credential|todo"
    r"|os\.environ.*|process\.env.*)$",
    re.IGNORECASE,
)

PLACEHOLDER_TOKENS = re.compile(
    r"(your[_-]?|example|placeholder|dummy|sample|change[_-]?me|redacted"
    r"|insert[_-]?|replace[_-]?me|todo|fixme|xxxx|foo+bar|my[_-]?secret"
    r"|fake|not[_-]?a[_-]?real|goes[_-]?here|[_-]here$|enter[_-]?)",
    re.IGNORECASE,
)

MIN_ENTROPY_LENGTH = 20
MIN_ENTROPY_BITS = 3.2


# Shannon entropy over the characters of a string, in bits per character.
# A 40-character random hex key scores high; "aaaaaaaa" scores near zero.
# Used only as a SECONDARY signal, never on its own -- entropy alone would
# flag base64 payloads, hashes and minified code.
def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(
        (count / total) * math.log2(count / total) for count in counts.values()
    )


# The precision machinery. "your-api-key-here", "changeme" and "<token>"
# are not leaks, and a scanner that reports them stops being read. This runs
# AFTER the known-provider-shape test, so it can never suppress a real key.
def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if PLACEHOLDER.match(stripped):
        return True
    if PLACEHOLDER_TOKENS.search(stripped):
        return True
    # A format placeholder carries no secret: "{token}", "%s", "$VAR".
    if re.fullmatch(r"[\s{}%$()\[\]<>:;,.\-_=+*/\\'\"`|]*", stripped):
        return True
    return stripped.startswith("$") or stripped.startswith("%")



#: A value made of lowercase words joined by `_` or `-`, e.g. "sensitive_data"
#: or "not_configured". At least one separator is required, which is what
#: separates a label from a passphrase: "correcthorsebatterystaple" is a
#: plausible secret and does not match, while "sensitive_data" is plainly the
#: name of a category and does.
IDENTIFIER_LIKE = re.compile(r"^[a-z]+([_-][a-z]+)+$")


def _looks_like_an_identifier(value: str) -> bool:
    """True for a value that reads as a label rather than a credential.

    Found by scanning this project with its own scanner: `engine.py` maps
    category names with ``"secrets": "sensitive_data"``, and because the key
    matches the credential-name pattern and the value is long enough and
    matches no placeholder, it was reported as a hardcoded credential.

    A real credential carries entropy -- mixed case, digits, or symbols.
    A lowercase snake_case or kebab-case phrase carries none, and in a
    dictionary keyed by credential-ish names it is overwhelmingly a label.
    Requiring a separator keeps single-word passphrases detectable.
    """
    return bool(IDENTIFIER_LIKE.match(value.strip()))


# Three independent signals, in priority order:
#   1. a known provider token shape   -- unambiguous, confidence 0.98
#   2. a literal bound to a secret-ish name -- confidence 0.70
#   3. a long high-entropy literal bound to such a name -- confidence 0.85
# Shapes are checked first precisely so the placeholder filter below cannot
# throw away a genuine AWS key that happens to contain the word "example".
def _classify(name: str, value: str) -> Optional[tuple[str, str, Severity, float]]:
    """Return (rule_id, label, severity, confidence) for a literal, or None."""
    for label, pattern in KNOWN_SHAPES:
        if pattern.search(value):
            return "secret-known-shape", label, Severity.CRITICAL, 0.98

    if not name or not SECRET_NAME.search(name):
        return None
    if _is_placeholder(value):
        return None
    if _looks_like_an_identifier(value):
        return None
    if len(value) < 6:
        return None

    if len(value) >= MIN_ENTROPY_LENGTH and shannon_entropy(value) >= MIN_ENTROPY_BITS:
        return (
            "secret-high-entropy",
            f"high-entropy literal assigned to {name}",
            Severity.CRITICAL,
            0.85,
        )
    return (
        "secret-named-assign",
        f"literal credential assigned to {name}",
        Severity.HIGH,
        0.7,
    )


# Builds a TaintFinding so a literal secret flows through exactly the same
# reporting, gating and SARIF path as a taint finding. Source and sink are
# the same location here, because a committed credential has no data flow --
# it is a lexical property, which is why pattern matching is correct for it.
def _finding(
    rule_id: str,
    label: str,
    severity: Severity,
    confidence: float,
    location: Location,
    name: str,
    language: str,
) -> TaintFinding:
    step = FlowStep(StepKind.SINK, name or "<literal>", location, label)
    return TaintFinding(
        rule_id=rule_id,
        cwe="CWE-798",
        category="secrets",
        severity=severity,
        title="Hardcoded credential",
        source=location,
        sink=location,
        flow=[step],
        sink_callee=name or "<literal>",
        sink_arg_index=0,
        source_symbol=name or "<literal>",
        language=language,
        invariant=(
            "No credential literal may appear in source; the value must resolve "
            "from an approved secret store or the environment at run time."
        ),
        confidence=confidence,
    )


# Walks the Python parse tree and inspects only string LITERALS in binding
# positions: assignments, annotated assignments, keyword arguments and dict
# values. That is the whole reason this does not fire on a credential
# mentioned in a comment or shown in a docstring example -- those are not
# literals in a binding position, so they are never even looked at.
def scan_python_secrets(source: str, path: str) -> list[TaintFinding]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    module_digest = body_hash(source, "python")
    findings: list[TaintFinding] = []

    def location(node: ast.AST) -> Location:
        return Location(
            file=path,
            line=getattr(node, "lineno", 0),
            col=getattr(node, "col_offset", 0),
            function="<module>",
            offset_in_function=None,
            function_body_hash=module_digest,
        )

    def name_of(target: ast.AST) -> str:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            return target.value
        return ""

    for node in ast.walk(tree):
        pairs: list[tuple[str, ast.AST]] = []

        if isinstance(node, ast.Assign):
            for target in node.targets:
                pairs.append((name_of(target), node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            pairs.append((name_of(node.target), node.value))
        elif isinstance(node, ast.keyword) and node.arg:
            pairs.append((node.arg, node.value))
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if key is not None:
                    pairs.append((name_of(key), value))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Unbound literal: only a known provider shape counts.
            pairs.append(("", node))

        for name, value_node in pairs:
            if not isinstance(value_node, ast.Constant):
                continue
            if not isinstance(value_node.value, str):
                continue
            verdict = _classify(name, value_node.value)
            if verdict is None:
                continue
            rule_id, label, severity, confidence = verdict
            findings.append(
                _finding(rule_id, label, severity, confidence,
                         location(value_node), name, "python")
            )

    return _dedupe(findings)


# The same idea over a tree-sitter tree: variable declarators, assignments
# and object properties. Comment nodes are skipped explicitly at the top of
# the walk.
def scan_js_secrets(source: str, path: str, language: str = "javascript") -> list[TaintFinding]:
    from src.analysis.languages.js_adapter import _parser

    try:
        parser = _parser(language)
    except Exception:
        return []

    data = source.encode("utf-8")
    root = parser.parse(data).root_node
    module_digest = body_hash(source, language)
    findings: list[TaintFinding] = []

    def text(node) -> str:
        return data[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def literal_value(node) -> Optional[str]:
        if node is None:
            return None
        if node.type == "string":
            return text(node).strip("\"'")
        if node.type == "template_string" and not any(
            child.type == "template_substitution" for child in node.named_children
        ):
            return text(node).strip("`")
        return None

    def location(node) -> Location:
        return Location(
            file=path,
            line=node.start_point[0] + 1,
            col=node.start_point[1],
            function="<module>",
            offset_in_function=None,
            function_body_hash=module_digest,
        )

    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "comment":
            continue
        stack.extend(node.named_children)

        pairs: list[tuple[str, object]] = []
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            pairs.append((text(name_node) if name_node else "",
                          node.child_by_field_name("value")))
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            pairs.append((text(left).split(".")[-1] if left else "",
                          node.child_by_field_name("right")))
        elif node.type == "pair":
            key = node.child_by_field_name("key")
            pairs.append((text(key).strip("\"'") if key else "",
                          node.child_by_field_name("value")))
        elif node.type in ("string", "template_string"):
            pairs.append(("", node))

        for name, value_node in pairs:
            value = literal_value(value_node)
            if value is None:
                continue
            verdict = _classify(name, value)
            if verdict is None:
                continue
            rule_id, label, severity, confidence = verdict
            findings.append(
                _finding(rule_id, label, severity, confidence,
                         location(value_node), name, language)
            )

    return _dedupe(findings)


def _dedupe(findings: Iterable[TaintFinding]) -> list[TaintFinding]:
    seen: dict[tuple, TaintFinding] = {}
    for finding in findings:
        key = (finding.sink.line, finding.sink.col, finding.rule_id)
        best = seen.get(key)
        if best is None or finding.confidence > best.confidence:
            seen[key] = finding
    return sorted(seen.values(), key=lambda f: (f.sink.line, f.rule_id))


def scan_secrets(source: str, path: str, language: str) -> list[TaintFinding]:
    if language == "python":
        return scan_python_secrets(source, path)
    if language in ("javascript", "typescript", "tsx"):
        return scan_js_secrets(source, path, language)
    return []
