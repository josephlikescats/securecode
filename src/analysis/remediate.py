"""Concrete remediation generated from the finding and the real source.

What this replaces was a lookup table of canned snippets. Asked to fix

    cursor.execute("SELECT * FROM users WHERE id=" + uid)

it returned a paragraph of unrelated code mentioning a ``user_id`` variable
that appears nowhere in the file, and when no template matched it returned the
string ``"# Review and fix this code according to security best practices"``.
Neither is a fix. Both are worse than silence, because a diff view renders them
as though they were.

The approach here is to rewrite the expression the analyser actually flagged,
using the names that are actually in the code. The taint finding carries the
sink's exact position, the callee, the tainted argument index and the flow, so
the sink expression can be located in the parse tree rather than matched by
pattern.

Three outcomes, and the caller can always tell them apart:

``rewrite``
    A concrete edit. ``fixed_source`` parses, and ``diff`` is a unified diff
    against the original. This is offered only when the transformation is
    semantics-preserving for the non-attack case.
``guarded``
    A validating guard inserted before the sink, where no rewrite of the sink
    itself is safe without knowing intent (path traversal is the common case).
``advisory``
    No safe automatic edit. Carries the specific expression, the invariant it
    breaks and what to change -- never generic advice.

Nothing here claims to have been applied. Producing the edit and applying it
are separate acts, and only the first one happens in this module.
"""

from __future__ import annotations

import ast
import difflib
from dataclasses import dataclass, field
from typing import Optional

from src.analysis.ir import TaintFinding
from src.analysis.rules import arg_description


@dataclass
class Fix:
    """A proposed remediation for one finding."""

    finding_id: str
    kind: str  # "rewrite" | "guarded" | "advisory"
    title: str
    rationale: str
    #: Unified diff against the original file. Empty for ``advisory``.
    diff: str = ""
    #: Full post-fix source. ``None`` for ``advisory``.
    fixed_source: Optional[str] = None
    #: The exact snippet the fix replaces, taken from the real file.
    original_snippet: str = ""
    #: The replacement, as it will appear.
    fixed_snippet: str = ""
    references: list[str] = field(default_factory=list)
    #: Confidence that the edit preserves behaviour for non-attack inputs.
    confidence: float = 0.0
    #: Set when the fix needs an import that is not present.
    requires_import: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "kind": self.kind,
            "title": self.title,
            "rationale": self.rationale,
            "diff": self.diff,
            "fixed_source": self.fixed_source,
            "original_snippet": self.original_snippet,
            "fixed_snippet": self.fixed_snippet,
            "references": self.references,
            "confidence": round(self.confidence, 2),
            "requires_import": self.requires_import,
            "applied": False,
        }


OWASP = {
    "CWE-89": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    "CWE-78": "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
    "CWE-22": "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
    "CWE-79": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    "CWE-94": "https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html",
    "CWE-502": "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
    "CWE-918": "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
}

#: DB-API parameter styles. sqlite3 and most file DBs use qmark; psycopg and
#: MySQLdb use format. Picking the wrong one produces code that raises at
#: runtime, so the module only rewrites when it can tell which applies.
_QMARK_HINTS = ("sqlite3", "sqlite", "aiosqlite")
_FORMAT_HINTS = ("psycopg", "pymysql", "mysql", "MySQLdb", "asyncpg")


def _unified(path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            n=3,
        )
    )


def _segment(source: str, node: ast.AST) -> str:
    try:
        return ast.get_source_segment(source, node) or ""
    except Exception:
        return ""


def _callee_name(node: ast.AST) -> str:
    """Dotted name of a call target, e.g. ``conn.cursor.execute``."""
    parts: list[str] = []
    current = node
    while True:
        if isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        elif isinstance(current, ast.Name):
            parts.append(current.id)
            break
        elif isinstance(current, ast.Call):
            current = current.func
        else:
            break
    return ".".join(reversed(parts))


def _find_call(
    tree: ast.AST, line: int, col: int, callee: str = ""
) -> Optional[ast.Call]:
    """The Call node the analyser flagged, located by position and callee.

    Position rather than pattern: the analyser already decided which call is
    the sink, and re-deriving that by matching text would be a second, weaker
    implementation of the same decision.

    Position alone is not enough. In ``open(p).read()`` both calls begin at the
    same column, and taking the nearest returned the outer ``.read()``, which
    has no arguments -- so every path finding fell through to an advisory. The
    callee reported by the analyser disambiguates them.
    """
    candidates: list[ast.Call] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node, "lineno", None) == line
    ]
    if not candidates:
        return None

    if callee:
        tail = callee.rsplit(".", 1)[-1]
        named = [c for c in candidates if _callee_name(c.func).rsplit(".", 1)[-1] == tail]
        if named:
            candidates = named

    return min(candidates, key=lambda n: abs(n.col_offset - col))


def _concat_parts(node: ast.AST) -> Optional[list[ast.AST]]:
    """Flatten ``"a" + b + "c"`` into its operands, or None if not a concat."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _concat_parts(node.left) or [node.left]
        right = _concat_parts(node.right) or [node.right]
        return left + right
    return None


def _fstring_parts(node: ast.AST) -> Optional[list[ast.AST]]:
    if isinstance(node, ast.JoinedStr):
        return list(node.values)
    return None


def _param_style(source: str) -> Optional[str]:
    """``?`` or ``%s``, decided from the driver the file imports."""
    lowered = source.lower()
    if any(hint in lowered for hint in _QMARK_HINTS):
        return "?"
    if any(hint in lowered for hint in _FORMAT_HINTS):
        return "%s"
    return None


def _sql_rewrite(
    source: str, path: str, finding: TaintFinding, tree: ast.AST, call: ast.Call
) -> Optional[Fix]:
    """Turn a concatenated or interpolated query into a parameterised one."""
    if not call.args:
        return None
    index = min(finding.sink_arg_index, len(call.args) - 1)
    query = call.args[index]

    parts = _concat_parts(query) or _fstring_parts(query)
    if not parts:
        return None

    style = _param_style(source)
    if style is None:
        # Guessing the parameter style produces code that raises at runtime.
        return None

    literal: list[str] = []
    params: list[str] = []
    for part in parts:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            literal.append(part.value)
        elif isinstance(part, ast.FormattedValue):
            expression = _segment(source, part.value)
            if not expression:
                return None
            literal.append(style)
            params.append(expression)
        else:
            expression = _segment(source, part)
            if not expression:
                return None
            literal.append(style)
            params.append(expression)

    if not params:
        return None

    # Strip SQL quotes that surrounded the interpolation. In
    # f"... n='{name}' ..." the literal parts end and begin with a quote, and
    # leaving them produces "n='?'" -- where the placeholder sits inside a
    # string literal and is never bound, so the query silently matches the
    # characters "?" instead of the value. This is the difference between a
    # fix and a new bug.
    # `slot`, not `index`: `index` is the argument position and reusing it
    # here silently rewrote the wrong argument.
    for slot in range(len(literal)):
        if literal[slot] != style:
            continue
        before = literal[slot - 1] if slot > 0 else ""
        after = literal[slot + 1] if slot + 1 < len(literal) else ""
        for quote_char in ("'", '"'):
            if before.endswith(quote_char) and after.startswith(quote_char):
                literal[slot - 1] = before[:-1]
                literal[slot + 1] = after[1:]
                break

    quote = '"' if '"' not in "".join(literal) else "'"
    new_query = f"{quote}{''.join(literal)}{quote}"
    params_tuple = f"({', '.join(params)},)" if len(params) == 1 else f"({', '.join(params)})"

    remaining = [_segment(source, a) for i, a in enumerate(call.args) if i != index]
    arguments = [new_query] + [a for a in remaining if a] + [params_tuple]
    callee = _segment(source, call.func)
    replacement = f"{callee}({', '.join(arguments)})"

    original = _segment(source, call)
    if not original or not callee:
        return None

    fixed_source = source.replace(original, replacement, 1)
    try:
        ast.parse(fixed_source)
    except SyntaxError:
        return None

    return Fix(
        finding_id=finding.stable_key(),
        kind="rewrite",
        title="Bind the value as a query parameter",
        rationale=(
            f"The query is built by joining SQL text to "
            f"{', '.join(params)}, so a value containing quotes or a semicolon "
            f"changes the statement's structure. Passing it as a bound "
            f"parameter sends it to the driver as data, which cannot alter the "
            f"parsed statement regardless of its contents."
        ),
        diff=_unified(path, source, fixed_source),
        fixed_source=fixed_source,
        original_snippet=original,
        fixed_snippet=replacement,
        references=[OWASP["CWE-89"]],
        confidence=0.92,
    )


def _command_rewrite(
    source: str, path: str, finding: TaintFinding, tree: ast.AST, call: ast.Call
) -> Optional[Fix]:
    """Replace a shell string with an argument vector, dropping ``shell=True``."""
    shell_kw = next((k for k in call.keywords if k.arg == "shell"), None)
    uses_shell = bool(
        shell_kw
        and isinstance(shell_kw.value, ast.Constant)
        and shell_kw.value.value is True
    )
    if not call.args:
        return None
    index = min(finding.sink_arg_index, len(call.args) - 1)
    command = call.args[index]
    parts = _concat_parts(command) or _fstring_parts(command)

    callee = _segment(source, call.func)
    original = _segment(source, call)
    if not callee or not original:
        return None

    if parts:
        # "git pull " + branch  ->  ["git", "pull", branch]
        vector: list[str] = []
        for part in parts:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                vector.extend(repr(token) for token in part.value.split())
            elif isinstance(part, ast.FormattedValue):
                expression = _segment(source, part.value)
                if not expression:
                    return None
                vector.append(expression)
            else:
                expression = _segment(source, part)
                if not expression:
                    return None
                vector.append(expression)
        argv = "[" + ", ".join(vector) + "]"
    else:
        expression = _segment(source, command)
        if not expression:
            return None
        argv = f"shlex.split({expression})"

    keywords = [
        f"{k.arg}={_segment(source, k.value)}"
        for k in call.keywords
        if k.arg and k.arg != "shell" and _segment(source, k.value)
    ]
    others = [_segment(source, a) for i, a in enumerate(call.args) if i != index]
    arguments = [argv] + [a for a in others if a] + keywords
    replacement = f"{callee}({', '.join(arguments)})"

    fixed_source = source.replace(original, replacement, 1)
    needs_shlex = argv.startswith("shlex.split") and "import shlex" not in source
    if needs_shlex:
        fixed_source = "import shlex\n" + fixed_source
    try:
        ast.parse(fixed_source)
    except SyntaxError:
        return None

    return Fix(
        finding_id=finding.stable_key(),
        kind="rewrite",
        title=(
            "Pass the command as an argument list"
            + (" and drop shell=True" if uses_shell else "")
        ),
        rationale=(
            "The command is assembled as a single string"
            + (" and handed to a shell" if uses_shell else "")
            + ", so shell metacharacters in the untrusted part -- `;`, `&&`, "
            "backticks -- are interpreted as syntax rather than text. Passing "
            "an argument vector hands the value to the process directly, with "
            "no shell to reinterpret it."
        ),
        diff=_unified(path, source, fixed_source),
        fixed_source=fixed_source,
        original_snippet=original,
        fixed_snippet=replacement,
        references=[OWASP["CWE-78"]],
        confidence=0.85 if parts else 0.72,
        requires_import="shlex" if needs_shlex else None,
    )


def _path_guard(
    source: str, path: str, finding: TaintFinding, tree: ast.AST, call: ast.Call
) -> Optional[Fix]:
    """Insert a containment check before a path sink.

    Deliberately a guard rather than a rewrite. Whether a path should be
    confined to a directory, restricted to a name, or allowed through is an
    application decision; rewriting it silently would change behaviour for
    legitimate inputs, which is exactly how a security fix turns into an
    outage. The edit names the variable that has to be checked.
    """
    if not call.args:
        return None
    index = min(finding.sink_arg_index, len(call.args) - 1)
    target = _segment(source, call.args[index])
    if not target:
        return None

    lines = source.splitlines(keepends=True)
    sink_line = finding.sink.line - 1
    if not (0 <= sink_line < len(lines)):
        return None
    indent = lines[sink_line][: len(lines[sink_line]) - len(lines[sink_line].lstrip())]

    guard = (
        f"{indent}# Confine the path to BASE_DIR before use.\n"
        f"{indent}_resolved = os.path.realpath(os.path.join(BASE_DIR, {target}))\n"
        f"{indent}if not _resolved.startswith(os.path.realpath(BASE_DIR) + os.sep):\n"
        f"{indent}    raise PermissionError({target!r} + \" escapes the allowed directory\")\n"
    )
    fixed_lines = lines[:sink_line] + [guard] + lines[sink_line:]
    fixed_source = "".join(fixed_lines)
    needs_os = "import os" not in source
    if needs_os:
        fixed_source = "import os\n" + fixed_source

    return Fix(
        finding_id=finding.stable_key(),
        kind="guarded",
        title=f"Confine {target} to an allowed directory",
        rationale=(
            f"{target} reaches a filesystem call without being constrained, so "
            f"a value containing `..` can address files outside the intended "
            f"directory. The guard resolves the path and rejects anything that "
            f"escapes BASE_DIR. **You must set BASE_DIR** to the directory this "
            f"endpoint is allowed to read; the check cannot be written for you "
            f"because only the application knows what that is."
        ),
        diff=_unified(path, source, fixed_source),
        fixed_source=fixed_source,
        original_snippet=lines[sink_line].rstrip("\n"),
        fixed_snippet=guard.rstrip("\n"),
        references=[OWASP["CWE-22"]],
        confidence=0.6,
        requires_import="os" if needs_os else None,
    )


def _advisory(finding: TaintFinding, source: str) -> Fix:
    """A specific statement of what must change, when no edit is safe.

    Still names the expression, the sink and the invariant. It must never
    degrade into generic advice -- that was the failure of the implementation
    this replaces.
    """
    lines = source.splitlines()
    sink_line = (
        lines[finding.sink.line - 1].strip()
        if 0 < finding.sink.line <= len(lines)
        else ""
    )
    chain = " -> ".join(step.symbol for step in finding.flow)
    return Fix(
        finding_id=finding.stable_key(),
        kind="advisory",
        title=f"Break the path from {finding.source_symbol} to {finding.sink_callee}",
        rationale=(
            f"Untrusted data enters at `{finding.source_symbol}` (line "
            f"{finding.source.line}) and reaches "
            f"{arg_description(finding.sink_arg_index)} of "
            f"`{finding.sink_callee}` (line "
            f"{finding.sink.line}) via {chain}. {finding.invariant} "
            f"No automatic rewrite is offered for this shape, because any edit "
            f"would have to guess the intended behaviour. Either validate the "
            f"value against an allow-list before this line, or change the sink "
            f"so the value cannot alter its structure."
        ),
        original_snippet=sink_line,
        references=[OWASP.get(finding.cwe, "")] if finding.cwe in OWASP else [],
        confidence=0.0,
    )


#: rule_id prefix -> builder. Matched on the rule the analyser fired, not on
#: text in the file.
_PYTHON_BUILDERS = {
    "py-sqli": _sql_rewrite,
    "py-cmdi": _command_rewrite,
    "py-cmdi-subprocess": _command_rewrite,
    "py-path": _path_guard,
}


def suggest(source: str, path: str, finding: TaintFinding) -> Fix:
    """The best available fix for one finding. Always returns something useful."""
    if finding.language != "python":
        # JS/TS rewriting needs the tree-sitter tree rather than ast; until
        # that is implemented, say so specifically rather than emit a template.
        return _advisory(finding, source)

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _advisory(finding, source)

    call = _find_call(tree, finding.sink.line, finding.sink.col, finding.sink_callee)
    if call is None:
        return _advisory(finding, source)

    builder = None
    for prefix, candidate in _PYTHON_BUILDERS.items():
        if finding.rule_id.startswith(prefix):
            builder = candidate
            break
    if builder is None:
        return _advisory(finding, source)

    try:
        fix = builder(source, path, finding, tree, call)
    except Exception:
        # A fix generator must never take down a scan.
        fix = None
    return fix or _advisory(finding, source)


def suggest_all(source: str, path: str, findings: list[TaintFinding]) -> list[Fix]:
    return [suggest(source, path, f) for f in findings if f.is_reported]
