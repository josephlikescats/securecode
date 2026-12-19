#!/usr/bin/env python3
"""Build the SecureCode code learner.

Reads the real source files, splits them into units (module header, constants,
classes, methods, functions), merges hand-written notes from ``notes.json``, and
emits one self-contained HTML page you step through with Next.

Nothing here invents code. Every unit shown is sliced out of the file on disk at
build time, so the walkthrough cannot drift from the implementation: rebuild it
and it tracks whatever the code says now.

    python demo/codelearner/build.py
"""

from __future__ import annotations

import ast
import html
import json
import pathlib
import re
import sys
from dataclasses import dataclass, field

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent

# The learning path, in the order a person should meet it: data model first,
# then the rules it is driven by, then the engines, then what consumes them.
TOUR: list[tuple[str, str, str]] = [
    ("src/analysis/ir.py", "The data model",
     "Every other file speaks in these types. Learn these names first and the rest reads easily."),
    ("src/analysis/rules.py", "The rule catalogue",
     "What the scanner knows is dangerous. Data, not code -- this is why adding coverage does not mean writing an analyser."),
    ("src/analysis/normalise.py", "Token-level normalisation",
     "Turns source into a canonical token stream. Load-bearing for the research half."),
    ("src/analysis/languages/python_adapter.py", "The Python taint engine",
     "The heart of the system. Abstract interpretation over the standard-library AST."),
    ("src/analysis/languages/js_adapter.py", "The JavaScript engine",
     "The same algorithm over a tree-sitter concrete syntax tree, plus JS-only sink shapes."),
    ("src/analysis/secrets.py", "Hardcoded credential detection",
     "The one place pattern matching is right -- applied to literals from the parse tree, never to lines."),
    ("src/analysis/engine.py", "Dispatch and the legacy bridge",
     "Routes a file to its analyser, and adapts findings for the fingerprint generator under study."),
    ("src/scan/runner.py", "Whole-program scanning",
     "Collects summaries across modules so a flow can cross file boundaries."),
    ("src/cli/main.py", "The command line and the gate",
     "Where findings become an exit code, which is the only thing CI understands."),
    ("src/report/sarif.py", "SARIF output",
     "Carries the taint path as codeFlows so GitHub renders source to sink."),
    ("src/models/attack_fingerprint.py", "The fingerprint generator",
     "The measurement subject. Deliberately unmodified -- its defects are the research result."),
    ("fpstudy/model.py", "Study data model",
     "Cases, outcomes and tallies. The outcome taxonomy is the part that matters."),
    ("fpstudy/schemes.py", "The three fingerprint schemes",
     "The shipped identifier, a reimplementation of the industrial one, and the proposed repair."),
    ("fpstudy/transforms.py", "The transformation battery",
     "Eight edits that must not fix anything. The harness verifies that claim rather than trusting it."),
    ("fpstudy/harness.py", "Running the matrix",
     "Applies each transform, re-detects, matches, compares. Where LOST is kept out of the churn rate."),
]

MAX_UNIT_LINES = 70  # longer bodies are shown in parts so no slide is unreadable


@dataclass
class Unit:
    key: str
    file: str
    title: str
    kind: str
    lineno: int
    end_lineno: int
    code: str
    signature: str = ""
    docstring: str = ""
    note: str = ""
    watch: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    part: str = ""


def dedent_block(text: str) -> str:
    lines = [ln for ln in text.splitlines()]
    pads = [len(ln) - len(ln.lstrip()) for ln in lines if ln.strip()]
    cut = min(pads) if pads else 0
    return "\n".join(ln[cut:] if len(ln) >= cut else ln for ln in lines)


def slice_lines(source_lines: list[str], start: int, end: int) -> str:
    return "\n".join(source_lines[start - 1:end])


def first_doc(node: ast.AST) -> str:
    try:
        doc = ast.get_docstring(node) or ""
    except TypeError:
        return ""
    return " ".join(doc.split()) if doc else ""


def signature_of(node: ast.AST, source_lines: list[str]) -> str:
    """The def/class line as written, without the body."""
    text = slice_lines(source_lines, node.lineno, getattr(node, "end_lineno", node.lineno))
    match = re.match(r"\s*(?:async\s+)?(?:def|class)[^\n]*?:(?=\s*(?:\n|$|#))", text, re.S)
    head = match.group(0) if match else text.splitlines()[0]
    return " ".join(head.split())


def called_names(node: ast.AST) -> list[str]:
    """Function names this unit calls, for the 'talks to' line."""
    seen: list[str] = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        target = sub.func
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        if name and name not in seen and not name.startswith("_") is False:
            pass
        if name and name not in seen:
            seen.append(name)
    skip = {"len", "str", "int", "list", "dict", "set", "tuple", "sorted", "print",
            "isinstance", "getattr", "append", "join", "format", "range", "min",
            "max", "enumerate", "zip", "any", "all", "sum", "repr", "bool", "split",
            "strip", "get", "items", "keys", "values", "add", "update", "extend"}
    return [n for n in seen if n not in skip][:8]


def split_long(code: str, title: str) -> list[tuple[str, str]]:
    """Break an over-long unit into readable parts on blank-line boundaries."""
    lines = code.splitlines()
    if len(lines) <= MAX_UNIT_LINES:
        return [(code, "")]

    parts: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        current.append(line)
        if len(current) >= MAX_UNIT_LINES and not line.strip():
            parts.append(current)
            current = []
    if current:
        if parts and len(current) < 12:
            parts[-1].extend(current)
        else:
            parts.append(current)
    total = len(parts)
    return [("\n".join(p), f"part {i + 1} of {total}") for i, p in enumerate(parts)]


def units_for(rel: str, notes: dict) -> list[Unit]:
    path = ROOT / rel
    source = path.read_text(encoding="utf-8")
    source_lines = source.splitlines()
    tree = ast.parse(source)
    out: list[Unit] = []

    def note_for(key: str) -> tuple[str, list[str]]:
        entry = notes.get(key) or {}
        return entry.get("note", ""), entry.get("watch", []) or []

    def emit(key: str, title: str, kind: str, code: str, lineno: int, end: int,
             signature: str = "", doc: str = "", calls: list[str] | None = None) -> None:
        note, watch = note_for(key)
        for body, part in split_long(code, title):
            out.append(Unit(
                key=key, file=rel, title=title, kind=kind, lineno=lineno,
                end_lineno=end, code=body, signature=signature, docstring=doc,
                note=note if not part or part.startswith("part 1") else "",
                watch=watch if not part or part.startswith("part 1") else [],
                calls=calls or [], part=part,
            ))

    # --- module header: docstring and imports -----------------------------
    module_doc = ast.get_docstring(tree) or ""
    header_end = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)) or (
            isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        ):
            header_end = max(header_end, getattr(node, "end_lineno", node.lineno))
        else:
            break
    if header_end:
        emit(f"{rel}::__module__", "Module header and imports", "header",
             slice_lines(source_lines, 1, header_end), 1, header_end,
             doc=" ".join(module_doc.split()))

    # --- top-level statements ---------------------------------------------
    pending_consts: list[ast.stmt] = []

    def flush_consts() -> None:
        nonlocal pending_consts
        if not pending_consts:
            return
        start = pending_consts[0].lineno
        end = getattr(pending_consts[-1], "end_lineno", pending_consts[-1].lineno)
        names = []
        for stmt in pending_consts:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    names.append(t.id)
        label = ", ".join(names[:3]) + ("..." if len(names) > 3 else "")
        emit(f"{rel}::consts::{names[0] if names else start}",
             f"Module constants: {label}", "const",
             slice_lines(source_lines, start, end), start, end)
        pending_consts = []

    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            pending_consts.append(node)
            continue
        flush_consts()

        if isinstance(node, ast.ClassDef):
            methods = [c for c in node.body if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef))]
            body_end = methods[0].lineno - 1 if methods else getattr(node, "end_lineno", node.lineno)
            decor = min([d.lineno for d in node.decorator_list], default=node.lineno)
            emit(f"{rel}::{node.name}", f"class {node.name}", "class",
                 slice_lines(source_lines, decor, body_end), decor, body_end,
                 signature=signature_of(node, source_lines), doc=first_doc(node))
            for m in methods:
                mdecor = min([d.lineno for d in m.decorator_list], default=m.lineno)
                emit(f"{rel}::{node.name}.{m.name}", f"{node.name}.{m.name}()", "method",
                     dedent_block(slice_lines(source_lines, mdecor, getattr(m, "end_lineno", m.lineno))),
                     mdecor, getattr(m, "end_lineno", m.lineno),
                     signature=signature_of(m, source_lines), doc=first_doc(m),
                     calls=called_names(m))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decor = min([d.lineno for d in node.decorator_list], default=node.lineno)
            emit(f"{rel}::{node.name}", f"{node.name}()", "function",
                 slice_lines(source_lines, decor, getattr(node, "end_lineno", node.lineno)),
                 decor, getattr(node, "end_lineno", node.lineno),
                 signature=signature_of(node, source_lines), doc=first_doc(node),
                 calls=called_names(node))
    flush_consts()
    return out


def build() -> tuple[str, dict]:
    notes = json.loads((HERE / "notes.json").read_text(encoding="utf-8"))
    files_payload = []
    total = 0
    annotated = 0

    for rel, title, blurb in TOUR:
        if not (ROOT / rel).exists():
            print(f"  skipped (missing): {rel}", file=sys.stderr)
            continue
        units = units_for(rel, notes)
        total += len(units)
        annotated += sum(1 for u in units if u.note)
        files_payload.append({
            "path": rel,
            "title": title,
            "blurb": blurb,
            "intro": notes.get(f"{rel}::__file__", {}).get("note", ""),
            "lines": len((ROOT / rel).read_text(encoding="utf-8").splitlines()),
            "units": [
                {
                    "key": u.key, "title": u.title, "kind": u.kind,
                    "line": u.lineno, "endLine": u.end_lineno, "code": u.code,
                    "sig": u.signature, "doc": u.docstring, "note": u.note,
                    "watch": u.watch, "calls": u.calls, "part": u.part,
                }
                for u in units
            ],
        })
        print(f"  {rel:46} {len(units):3} units")

    stats = {"files": len(files_payload), "units": total, "annotated": annotated}
    print(f"\n  {total} units across {len(files_payload)} files; "
          f"{annotated} carry a written explanation")
    return json.dumps(files_payload, ensure_ascii=False), stats


def main() -> int:
    print("Building the SecureCode code learner...\n")
    payload, stats = build()
    template = (HERE / "template.html").read_text(encoding="utf-8")

    # The payload is embedded inside a <script> element, so any "</" sequence in
    # the source would close it early. The rule catalogue genuinely contains
    # "<script>alert(1)</script>" as an XSS test input, which broke the page the
    # first time this was built. U+2028 and U+2029 are escaped for older engines
    # that treat them as line terminators inside string literals.
    payload = (payload.replace("</", "<\\/")
                      .replace("\u2028", "\\u2028")
                      .replace("\u2029", "\\u2029"))
    page = template.replace("/*__DATA__*/", payload)
    page = page.replace("__UNIT_COUNT__", str(stats["units"]))
    page = page.replace("__FILE_COUNT__", str(stats["files"]))
    out = HERE / "dist" / "SecureCode-Code-Learner.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    size = out.stat().st_size / 1024
    print(f"\n  wrote {out}  ({size:.0f} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
