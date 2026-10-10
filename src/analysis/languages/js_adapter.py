"""JavaScript and TypeScript taint analysis over tree-sitter.

Mirrors the Python analyzer's abstract interpretation, but over a concrete
syntax tree rather than a typed AST. Tree-sitter replaces the brace-matching
scope resolution the study's first draft used (BRIEF task 4): arrow functions,
object-literal methods and nested closures all resolve correctly, and a brace
inside a string or a regex no longer ends a function.

Two JavaScript-specific sink shapes are handled that have no Python analogue:

* assignment sinks -- ``el.innerHTML = tainted`` is a sink with no call;
* template literals -- the dominant string-building form, so the equivalent
  of Python's f-string interpolation.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Optional

from src.analysis.ir import (
    FlowStep,
    Location,
    ScanOutcome,
    StepKind,
    TaintFinding,
    body_hash,
)
from src.analysis.languages.python_adapter import (
    ParamSink,
    TaintValue,
    dedupe_findings,
    merge,
)
from src.analysis.rules import (
    RECEIVER,
    RULESETS,
    RuleSet,
    SinkRule,
    arg_description,
)

MAX_ROUNDS = 3

STR_PROPAGATORS = frozenset(
    {
        "String", "toString", "concat", "join", "replace", "replaceAll", "trim",
        "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "slice", "substr",
        "substring", "split", "padStart", "padEnd", "repeat", "normalize",
        "get", "at", "pop", "shift", "find", "map", "filter", "decodeURI",
        "decodeURIComponent", "parse", "stringify", "json", "text", "format",
    }
)

FUNCTION_NODES = (
    "function_declaration",
    "function_expression",
    "function",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
)

_STATEMENT_CONTAINERS = ("statement_block", "program", "class_body")

# Names resolved by the runtime or the host, so not "external" when unbound.
JS_GLOBALS = frozenset(
    {
        "console", "window", "document", "process", "require", "module",
        "exports", "global", "globalThis", "JSON", "Math", "Date", "Object",
        "Array", "String", "Number", "Boolean", "Promise", "Symbol", "Map",
        "Set", "WeakMap", "WeakSet", "Error", "TypeError", "RangeError",
        "RegExp", "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURI",
        "encodeURIComponent", "decodeURI", "decodeURIComponent", "setTimeout",
        "setInterval", "clearTimeout", "clearInterval", "fetch", "URL",
        "URLSearchParams", "Buffer", "__dirname", "__filename", "undefined",
        "NaN", "Infinity", "this", "arguments", "location", "navigator",
        "localStorage", "sessionStorage", "history", "alert", "eval",
        "Function", "Reflect", "Proxy", "BigInt", "structuredClone",
        "queueMicrotask", "TextEncoder", "TextDecoder", "AbortController",
        "Headers", "Request", "Response", "React", "Intl", "Atomics",
        "ArrayBuffer", "DataView", "Uint8Array", "crypto", "performance",
        "super", "import", "async", "await",
    }
)

# Node types whose named children sit in a binding position.
_BINDING_CONTAINERS = (
    "formal_parameters", "object_pattern", "array_pattern", "import_clause",
    "named_imports", "import_specifier", "namespace_import", "catch_clause",
)

_BINDING_FIELDS = {
    "variable_declarator": ("name",),
    "function_declaration": ("name",),
    "generator_function_declaration": ("name",),
    "function_expression": ("name",),
    "class_declaration": ("name",),
    "method_definition": ("name",),
    "for_in_statement": ("left",),
    "assignment_pattern": ("left",),
    "required_parameter": ("pattern",),
    "optional_parameter": ("pattern",),
    "public_field_definition": ("name",),
}


def collect_declared_names(root, text) -> set[str]:
    """Every name bound anywhere in the file.

    Collected without regard to scope: that can only cause a bound name to
    look bound in a scope where it is not, which loses a finding rather than
    inventing one.
    """
    names: set[str] = set()

    def harvest(node) -> None:
        if node is None:
            return
        if node.type in ("identifier", "shorthand_property_identifier_pattern",
                         "property_identifier"):
            names.add(text(node))
            return
        for child in node.named_children:
            harvest(child)

    stack = [root]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        if node.type in _BINDING_CONTAINERS:
            harvest(node)
            continue
        for field_name in _BINDING_FIELDS.get(node.type, ()):
            harvest(node.child_by_field_name(field_name))
        if node.type in FUNCTION_NODES:
            harvest(node.child_by_field_name("parameter"))
    return names


@lru_cache(maxsize=4)
def _parser(language: str):
    from tree_sitter import Language, Parser

    if language == "javascript":
        import tree_sitter_javascript as grammar

        return Parser(Language(grammar.language()))
    if language in ("typescript", "tsx"):
        import tree_sitter_typescript as grammar

        lang = (
            grammar.language_tsx() if language == "tsx" else grammar.language_typescript()
        )
        return Parser(Language(lang))
    raise ValueError(f"unsupported language: {language}")


@dataclass
class JsFunction:
    qualname: str
    node: object
    lineno: int
    end_lineno: int
    params: list[str]
    body_digest: str


@dataclass
class Summary:
    returns_params: frozenset[int] = frozenset()
    param_sinks: dict[int, list[ParamSink]] = field(default_factory=dict)


class JsAnalyzer:
    def __init__(self, language: str = "javascript"):
        self.language = language
        self.rules: RuleSet = RULESETS.get(language, RULESETS["javascript"])

    # -- entry point -------------------------------------------------------

    def scan(self, source: str, path: str) -> ScanOutcome:
        try:
            parser = _parser(self.language)
        except Exception as exc:  # grammar missing or unloadable
            return ScanOutcome(
                file=path, language=self.language, findings=[], parse_ok=False,
                error=f"parser unavailable: {exc}",
                lines=len(source.splitlines()),
            )

        self.data = source.encode("utf-8")
        self.path = path
        tree = parser.parse(self.data)
        root = tree.root_node

        if root.has_error:
            # A parse error does not abort the scan -- tree-sitter recovers --
            # but it is recorded so the harness can distinguish an analysis
            # failure from a genuine absence of findings.
            error = "parse recovered with errors"
        else:
            error = None

        self.module_digest = body_hash(source, self.language)
        self.declared = collect_declared_names(root, self.text) | JS_GLOBALS
        self.functions = self._index_functions(root)

        self.summaries: dict[str, Summary] = {}
        findings: list[TaintFinding] = []
        for round_index in range(MAX_ROUNDS):
            findings = []
            new_summaries: dict[str, Summary] = {}
            for info in self.functions.values():
                collected, summary = self._analyze_function(info, round_index)
                findings.extend(collected)
                new_summaries[info.qualname] = summary
            findings.extend(self._analyze_module(root))
            if new_summaries == self.summaries:
                self.summaries = new_summaries
                break
            self.summaries = new_summaries

        return ScanOutcome(
            file=path,
            language=self.language,
            findings=self._dedupe(findings),
            parse_ok=not root.has_error,
            error=error,
            functions_seen=len(self.functions),
            lines=len(source.splitlines()),
        )

    # -- tree helpers ------------------------------------------------------

    def text(self, node) -> str:
        return self.data[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def _loc(self, node, info: Optional[JsFunction]) -> Location:
        line = node.start_point[0] + 1
        return Location(
            file=self.path,
            line=line,
            col=node.start_point[1],
            end_line=node.end_point[0] + 1,
            end_col=node.end_point[1],
            function=info.qualname if info else "<module>",
            offset_in_function=(line - info.lineno if info else None),
            function_body_hash=info.body_digest if info else self.module_digest,
        )

    def _index_functions(self, root) -> dict[str, JsFunction]:
        out: dict[str, JsFunction] = {}

        def name_for(node, fallback: str) -> str:
            named = node.child_by_field_name("name")
            if named is not None:
                return self.text(named)
            parent = node.parent
            # const handler = (req) => {...}  /  foo: function () {}
            if parent is not None and parent.type in (
                "variable_declarator", "pair", "assignment_expression",
                "public_field_definition",
            ):
                target = parent.child_by_field_name(
                    "name"
                ) or parent.child_by_field_name("left") or parent.child_by_field_name("key")
                if target is not None:
                    return self.text(target)
            # app.get("/x", (req, res) => {...}) -- name it for the route.
            #
            # The label must not contain a line number. It used to read
            # "router.get#handler@191", which made the enclosing-function name
            # move whenever anything above it shifted. TaintFinding.stable_key
            # is built from that name, so the harness lost the finding after
            # any line-shifting edit and recorded a spurious LOST -- a harness
            # defect reading as a detector limitation. Measured on the corpus:
            # 35 such cells, 30 of them JavaScript route handlers.
            #
            # The route path is the natural stable discriminator, and the
            # argument index keeps middleware chains distinct.
            if parent is not None and parent.type == "arguments":
                call = parent.parent
                if call is not None and call.type == "call_expression":
                    callee = call.child_by_field_name("function")
                    if callee is not None:
                        route = ""
                        for arg in parent.named_children:
                            if arg.type in ("string", "template_string"):
                                route = ":" + self.text(arg).strip("\"'`")
                                break
                        position = sum(
                            1
                            for arg in parent.named_children
                            if arg.type in FUNCTION_NODES
                            and arg.start_byte < node.start_byte
                        )
                        return f"{self.text(callee)}#handler{route}#{position}"
            return fallback

        def params_for(node) -> list[str]:
            holder = node.child_by_field_name("parameters")
            names: list[str] = []
            if holder is None:
                # Single-parameter arrow: req => ...
                single = node.child_by_field_name("parameter")
                if single is not None:
                    names.append(self.text(single))
                return names
            for child in holder.named_children:
                if child.type == "identifier":
                    names.append(self.text(child))
                elif child.type in ("required_parameter", "optional_parameter"):
                    pattern = child.child_by_field_name("pattern")
                    if pattern is not None:
                        names.append(self.text(pattern))
                elif child.type in ("assignment_pattern",):
                    left = child.child_by_field_name("left")
                    if left is not None:
                        names.append(self.text(left))
                else:
                    names.append(self.text(child))
            return names

        counter = [0]

        def walk(node, prefix: str) -> None:
            for child in node.named_children:
                if child.type in FUNCTION_NODES:
                    counter[0] += 1
                    base = name_for(child, f"anon{counter[0]}")
                    qualname = f"{prefix}{base}"
                    # Two handlers can share a route and an index (the same
                    # path registered twice). Disambiguate by document order
                    # rather than letting one overwrite the other -- walk is
                    # ordered, so the suffix is stable under line shifts.
                    if qualname in out:
                        duplicate = 2
                        while f"{qualname}~{duplicate}" in out:
                            duplicate += 1
                        qualname = f"{qualname}~{duplicate}"
                    out[qualname] = JsFunction(
                        qualname=qualname,
                        node=child,
                        lineno=child.start_point[0] + 1,
                        end_lineno=child.end_point[0] + 1,
                        params=params_for(child),
                        body_digest=body_hash(self.text(child), self.language),
                    )
                    walk(child, qualname + ".")
                elif child.type == "class_declaration":
                    named = child.child_by_field_name("name")
                    label = self.text(named) if named is not None else "anonclass"
                    walk(child, f"{prefix}{label}.")
                else:
                    walk(child, prefix)

        walk(root, "")
        return out

    def _access_path(self, node) -> Optional[str]:
        if node is None:
            return None
        kind = node.type
        if kind in ("identifier", "property_identifier", "shorthand_property_identifier"):
            return self.text(node)
        if kind == "this":
            return "this"
        if kind == "member_expression":
            base = self._access_path(node.child_by_field_name("object"))
            prop = node.child_by_field_name("property")
            if base is None or prop is None:
                return None
            return f"{base}.{self.text(prop)}"
        if kind == "subscript_expression":
            base = self._access_path(node.child_by_field_name("object"))
            index = node.child_by_field_name("index")
            if base is not None and index is not None and index.type == "string":
                inner = self.text(index).strip("\"'`")
                if inner.isidentifier():
                    return f"{base}.{inner}"
            return base
        if kind == "call_expression":
            return self._access_path(node.child_by_field_name("function"))
        if kind == "new_expression":
            # `new AdmZip(buf).extractAllTo(dir)` resolves to
            # AdmZip.extractAllTo. Without this the member expression has no
            # base, the whole path is None, and no rule can match the call --
            # which is how constructor-rooted sinks stayed invisible.
            return self._access_path(node.child_by_field_name("constructor"))
        if kind in ("parenthesized_expression", "non_null_expression", "as_expression"):
            return self._access_path(node.named_children[0]) if node.named_children else None
        return None

    # -- analysis ----------------------------------------------------------

    def _analyze_module(self, root) -> list[TaintFinding]:
        ctx = _JsContext(self, None)
        ctx.run_statements(root, skip_functions=True)
        return ctx.findings

    def _analyze_function(
        self, info: JsFunction, round_index: int
    ) -> tuple[list[TaintFinding], Summary]:
        ctx = _JsContext(self, info)
        if round_index > 0:
            param_loc = self._loc(info.node, info)
            for index, name in enumerate(info.params):
                ctx.env[name] = TaintValue(
                    tainted=True,
                    source_location=param_loc,
                    source_symbol=f"parameter {name}",
                    steps=(
                        FlowStep(StepKind.SOURCE, name, param_loc,
                                 "function parameter, caller not in this file"),
                    ),
                    from_params=frozenset({index}),
                    symbolic=True,
                )
            ctx.symbolic_params = True

        body = info.node.child_by_field_name("body")
        if body is not None:
            if body.type in _STATEMENT_CONTAINERS:
                ctx.run_statements(body, skip_functions=True)
            else:
                # Concise arrow body: req => db.query(...)
                ctx.eval(body)
        return ctx.findings, Summary(
            returns_params=frozenset(ctx.returned_params),
            param_sinks=ctx.param_sinks,
        )

    def _dedupe(self, findings: list[TaintFinding]) -> list[TaintFinding]:
        return dedupe_findings(findings)


class _JsContext:
    def __init__(self, analyzer: JsAnalyzer, info: Optional[JsFunction]):
        self.a = analyzer
        self.info = info
        self.env: dict[str, TaintValue] = {}
        self.findings: list[TaintFinding] = []
        self.returned_params: set[int] = set()
        self.param_sinks: dict[int, list[ParamSink]] = {}
        self.symbolic_params = False

    # -- statements --------------------------------------------------------

    def run_statements(self, container, skip_functions: bool = True) -> None:
        for child in container.named_children:
            self.run_stmt(child, skip_functions)

    def run_stmt(self, node, skip_functions: bool = True) -> None:
        kind = node.type

        if kind in FUNCTION_NODES and skip_functions:
            return
        if kind == "class_declaration":
            return
        if kind == "comment":
            return

        if kind in ("lexical_declaration", "variable_declaration"):
            for declarator in node.named_children:
                if declarator.type != "variable_declarator":
                    continue
                value_node = declarator.child_by_field_name("value")
                name_node = declarator.child_by_field_name("name")
                if value_node is not None and value_node.type in FUNCTION_NODES:
                    continue
                value = self.eval(value_node) if value_node is not None else TaintValue.clean()
                if name_node is not None:
                    self.bind(name_node, value)
            return

        if kind == "expression_statement":
            inner = node.named_children[0] if node.named_children else None
            if inner is not None:
                self.eval(inner)
            return

        if kind == "return_statement":
            if node.named_children:
                value = self.eval(node.named_children[0])
                self.returned_params |= value.from_params
            return

        if kind == "if_statement":
            self.eval(node.child_by_field_name("condition"))
            blocks = [
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            ]
            self.run_branches([b for b in blocks if b is not None])
            return

        if kind in ("while_statement", "do_statement"):
            self.eval(node.child_by_field_name("condition"))
            self.run_loop(node.child_by_field_name("body"))
            return

        if kind in ("for_statement", "for_in_statement"):
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None:
                self.bind(left, self.eval(right))
            for field_name in ("initializer", "condition", "increment"):
                child = node.child_by_field_name(field_name)
                if child is not None:
                    self.run_stmt(child) if child.type.endswith("declaration") else self.eval(child)
            self.run_loop(node.child_by_field_name("body"))
            return

        if kind == "try_statement":
            for field_name in ("body", "handler", "finalizer"):
                child = node.child_by_field_name(field_name)
                if child is not None:
                    self.run_nested(child)
            return

        if kind == "statement_block":
            self.run_statements(node, skip_functions)
            return

        if kind == "throw_statement":
            for child in node.named_children:
                self.eval(child)
            return

        # Anything else that contains expressions still gets evaluated so a
        # sink is never missed because of an unmodelled statement wrapper.
        # Children are dispatched individually -- never the node itself, which
        # would recurse forever on wrappers like switch_statement.
        self.run_children(node, skip_functions)

    def run_children(self, node, skip_functions: bool = True) -> None:
        """Dispatch each child as a statement or an expression, as it fits."""
        for child in node.named_children:
            if child.type in FUNCTION_NODES or child.type == "comment":
                continue
            if (
                child.type in _STATEMENT_CONTAINERS
                or child.type.endswith("_statement")
                or child.type.endswith("_declaration")
                or child.type in ("switch_body", "switch_case", "switch_default",
                                  "catch_clause", "finally_clause", "else_clause")
            ):
                self.run_stmt(child, skip_functions)
            else:
                self.eval(child)

    def run_nested(self, node, _seen: Optional[set] = None) -> None:
        """Enter a block, a single statement, or a clause wrapper."""
        if node is None:
            return
        if node.type in _STATEMENT_CONTAINERS:
            self.run_statements(node)
        elif node.type in ("catch_clause", "finally_clause", "else_clause"):
            self.run_children(node)
        else:
            self.run_stmt(node)

    def run_branches(self, blocks: list) -> None:
        base = dict(self.env)
        results = []
        for block in blocks:
            self.env = dict(base)
            self.run_nested(block)
            results.append(self.env)
        joined = dict(base)
        for env in results:
            for name, value in env.items():
                joined[name] = merge(joined.get(name, TaintValue.clean()), value)
        self.env = joined

    def run_loop(self, body) -> None:
        if body is None:
            return
        before = dict(self.env)
        self.run_nested(body)
        if self.env != before:
            self.run_nested(body)

    # -- binding -----------------------------------------------------------

    def bind(self, target, value: TaintValue) -> None:
        if target.type in ("array_pattern", "object_pattern"):
            for child in target.named_children:
                self.bind(child, value)
            return
        name = self.a._access_path(target) or self.a.text(target)
        if value.tainted:
            value = value.with_step(
                FlowStep(StepKind.ASSIGN, name, self.a._loc(target, self.info),
                         "assignment")
            )
        self.env[name] = value

    def lookup(self, node) -> TaintValue:
        name = self.a._access_path(node)
        if name is None:
            return TaintValue.clean()
        if name in self.env:
            return self.env[name]
        for known, value in self.env.items():
            if value.tainted and name.startswith(known + "."):
                return value
        return TaintValue.clean()

    # -- expressions -------------------------------------------------------

    def eval(self, node) -> TaintValue:
        if node is None:
            return TaintValue.clean()
        kind = node.type

        if kind in ("string", "number", "true", "false", "null", "undefined",
                    "regex", "comment"):
            return TaintValue.clean()

        if kind in ("parenthesized_expression", "non_null_expression",
                    "as_expression", "satisfies_expression", "await_expression",
                    "type_assertion", "spread_element", "unary_expression"):
            inner = node.named_children[0] if node.named_children else None
            return self.eval(inner)

        if kind in ("identifier", "member_expression", "subscript_expression",
                    "this"):
            path = self.a._access_path(node)
            if path:
                rule = self.a.rules.source_for(path)
                if rule and path not in self.env:
                    return self._source_value(node, path, rule)
            value = self.lookup(node)
            if value.tainted and kind != "identifier":
                step = (
                    StepKind.INDEX if kind == "subscript_expression"
                    else StepKind.ATTRIBUTE
                )
                return value.with_step(
                    FlowStep(step, path or "<expr>", self.a._loc(node, self.info),
                             "property read")
                )
            if (
                not value.tainted
                and kind == "identifier"
                and self.a.text(node) not in self.a.declared
            ):
                return self._external_value(node, self.a.text(node))
            return value

        if kind in ("binary_expression", "augmented_assignment_expression"):
            left = self.eval(node.child_by_field_name("left"))
            right = self.eval(node.child_by_field_name("right"))
            combined = merge(left, right)
            if kind == "augmented_assignment_expression":
                target = node.child_by_field_name("left")
                if combined.tainted:
                    combined = combined.with_step(
                        FlowStep(StepKind.CONCAT, self.a._access_path(target) or "<expr>",
                                 self.a._loc(node, self.info), "augmented assignment")
                    )
                self._assignment_sink(node, target, combined)
                if target is not None:
                    self.bind(target, combined)
                return combined
            if not combined.tainted:
                return combined
            return combined.with_step(
                FlowStep(StepKind.CONCAT, "concat", self.a._loc(node, self.info),
                         "binary operation")
            )

        if kind == "template_string":
            value = TaintValue.clean()
            for child in node.named_children:
                if child.type == "template_substitution":
                    for sub in child.named_children:
                        value = merge(value, self.eval(sub))
            if value.tainted:
                return value.with_step(
                    FlowStep(StepKind.FORMAT, "template",
                             self.a._loc(node, self.info), "template literal")
                )
            return value

        if kind == "assignment_expression":
            target = node.child_by_field_name("left")
            value = self.eval(node.child_by_field_name("right"))
            self._assignment_sink(node, target, value)
            if target is not None:
                self.bind(target, value)
            return value

        if kind == "ternary_expression":
            self.eval(node.child_by_field_name("condition"))
            return merge(
                self.eval(node.child_by_field_name("consequence")),
                self.eval(node.child_by_field_name("alternative")),
            )

        if kind in ("array", "object", "arguments", "sequence_expression"):
            value = TaintValue.clean()
            for child in node.named_children:
                value = merge(value, self.eval(child))
            return value

        if kind == "pair":
            return self.eval(node.child_by_field_name("value"))

        if kind == "jsx_attribute":
            return self._jsx_attribute_sink(node)

        if kind == "call_expression":
            return self.eval_call(node)

        if kind in FUNCTION_NODES:
            return TaintValue.clean()

        value = TaintValue.clean()
        for child in node.named_children:
            value = merge(value, self.eval(child))
        return value

    def _source_value(self, node, path: str, rule) -> TaintValue:
        loc = self.a._loc(node, self.info)
        return TaintValue(
            tainted=True,
            source_location=loc,
            source_symbol=path,
            steps=(FlowStep(StepKind.SOURCE, path, loc, rule.description),),
            confidence=rule.confidence,
        )

    def _external_value(self, node, name: str) -> TaintValue:
        """An identifier with no binding anywhere in this file.

        Treated like an unresolved parameter: reported, marked symbolic, and
        discounted, because its origin is outside the analysed scope.
        """
        loc = self.a._loc(node, self.info)
        return TaintValue(
            tainted=True,
            source_location=loc,
            source_symbol=f"external {name}",
            steps=(
                FlowStep(StepKind.SOURCE, name, loc,
                         "name is not declared in this file"),
            ),
            symbolic=True,
        )

    def _assignment_sink(self, node, target, value: TaintValue) -> None:
        """``el.innerHTML = tainted`` -- a sink reached without a call."""
        if target is None or not value.tainted:
            return
        path = self.a._access_path(target)
        if not path:
            return
        for rule in self.a.rules.sinks_for(path):
            if not _assignable(rule):
                continue
            if value.symbolic:
                sink_loc = self.a._loc(node, self.info)
                for param_index in value.from_params:
                    self.param_sinks.setdefault(param_index, []).append(
                        (rule, 0, sink_loc, path)
                    )
                self._emit(node, rule, path, 0, value, unresolved=True)
                continue
            self._emit(node, rule, path, 0, value)

    def _jsx_attribute_sink(self, node) -> TaintValue:
        """``<div dangerouslySetInnerHTML={{__html: tainted}} />``.

        A third sink shape with no Python analogue: not a call, so
        ``_check_sink`` never sees it, and not an assignment, so
        ``_assignment_sink`` does not either. React's main XSS sink, and this
        project ships a React app.
        """
        children = [c for c in node.named_children if c.type != "comment"]
        if not children:
            return TaintValue.clean()

        name_node = node.child_by_field_name("name") or children[0]
        name = self.a.text(name_node)

        value = TaintValue.clean()
        for child in children:
            if child is name_node:
                continue
            value = merge(value, self.eval(child))

        if not name or not value.tainted:
            return value

        for rule in self.a.rules.sinks_for(name):
            if value.symbolic:
                sink_loc = self.a._loc(node, self.info)
                for param_index in value.from_params:
                    self.param_sinks.setdefault(param_index, []).append(
                        (rule, 0, sink_loc, name)
                    )
                self._emit(node, rule, name, 0, value, unresolved=True)
                continue
            self._emit(node, rule, name, 0, value)
        return value

    def eval_call(self, node) -> TaintValue:
        callee = node.child_by_field_name("function")
        path = self.a._access_path(callee) or ""
        tail = path.split(".")[-1]

        # The receiver is evaluated once, here, and reused: both for the rules
        # that ask about it and for the propagation below. Evaluating it twice
        # would re-run the inner call and report its sinks a second time --
        # `new AdmZip(req.query.f).extractAllTo(dir)` would emit two findings
        # for one line.
        receiver = TaintValue.clean()
        if callee is not None and callee.type == "member_expression":
            receiver = self.eval(callee.child_by_field_name("object"))

        arg_holder = node.child_by_field_name("arguments")
        arg_nodes = (
            [c for c in arg_holder.named_children if c.type != "comment"]
            if arg_holder is not None else []
        )
        args = [self.eval(a) for a in arg_nodes]
        options = self._option_keys(arg_nodes)

        source_rule = self.a.rules.source_for(path)
        if source_rule:
            return self._source_value(node, path, source_rule)

        for rule in self.a.rules.sinks_for(path):
            self._check_sink(node, rule, path, args, options, receiver)

        self._check_call_summary(node, path, args)

        sanitizer = self.a.rules.sanitizer_for(path)
        if sanitizer:
            value = TaintValue.clean()
            for arg in args:
                value = merge(value, arg)
            if not value.tainted:
                return value
            scopes = sanitizer.cwes or ("*",)
            marks = frozenset(f"{sanitizer.id}@{scope}" for scope in scopes)
            return replace(value, sanitized_for=value.sanitized_for | marks)

        if tail in STR_PROPAGATORS:
            value = receiver
            for arg in args:
                value = merge(value, arg)
            if value.tainted:
                return value.with_step(
                    FlowStep(StepKind.CALL_RETURN, tail,
                             self.a._loc(node, self.info), "string operation")
                )
            return value

        summary = self._summary_for(path)
        if summary is not None:
            value = TaintValue.clean()
            for index in summary.returns_params:
                if index < len(args):
                    value = merge(value, args[index])
            if value.tainted:
                return value.with_step(
                    FlowStep(StepKind.CALL_RETURN, path,
                             self.a._loc(node, self.info), "returned by callee")
                )
            return value

        if receiver.tainted:
            return receiver.with_step(
                FlowStep(StepKind.CALL_RETURN, tail, self.a._loc(node, self.info),
                         "method on tainted receiver")
            )
        return TaintValue.clean()

    def _summary_for(self, path: str) -> Optional[Summary]:
        if path in self.a.summaries:
            return self.a.summaries[path]
        tail = path.split(".")[-1]
        for qualname, summary in self.a.summaries.items():
            if qualname == tail or qualname.endswith("." + tail):
                return summary
        return None

    def _option_keys(self, arg_nodes) -> dict[str, object]:
        """Keys of every object-literal argument, mapped to their value node.

        JavaScript has no keyword arguments; the same information arrives as
        an options object, so ``tar.x({file, filter})`` is this language's
        ``extractall(filter=...)``.

        Only literal objects written at the call site are read: an options
        object built elsewhere is not resolved, so it reads as having no
        options at all. That cuts both ways and the direction is per rule --
        a ``safe_kwarg`` rule then reports (it cannot see the handling), a
        ``requires_kwarg`` rule then stays silent (it cannot see the opt-in).
        Both are recorded as known limits in tests/test_rule_coverage_js.py
        rather than left for a user to discover.
        """
        found: dict[str, object] = {}
        for arg in arg_nodes:
            if arg.type != "object":
                continue
            for pair in arg.named_children:
                if pair.type == "shorthand_property_identifier":
                    found.setdefault(self.a.text(pair), None)
                    continue
                if pair.type != "pair":
                    continue
                key = pair.child_by_field_name("key")
                if key is None:
                    continue
                name = self.a.text(key).strip("'\"`")
                found[name] = pair.child_by_field_name("value")
        return found

    def _check_sink(
        self, node, rule: SinkRule, path: str, args: list,
        options: Optional[dict] = None, receiver: Optional[TaintValue] = None,
    ) -> None:
        options = options or {}

        if rule.requires_kwarg:
            # e.g. libxmljs.parseXml(xml) is safe; {noent: true} opts into
            # entity expansion and is what makes the call a sink.
            enabled = False
            for name in rule.requires_kwarg:
                if name not in options:
                    continue
                value_node = options[name]
                enabled = value_node is None or self.a.text(value_node) not in (
                    "false", "0", "null", "undefined", '""', "''",
                )
            if not enabled:
                return

        if rule.safe_kwarg and set(rule.safe_kwarg) & set(options):
            return

        for index in rule.arg_indices:
            if index == RECEIVER:
                value = receiver
                if value is None:
                    continue
            elif index >= len(args):
                continue
            else:
                value = args[index]
            if not value.tainted:
                continue
            if value.symbolic:
                sink_loc = self.a._loc(node, self.info)
                for param_index in value.from_params:
                    self.param_sinks.setdefault(param_index, []).append(
                        (rule, index, sink_loc, path)
                    )
                self._emit(node, rule, path, index, value, unresolved=True)
                continue
            self._emit(node, rule, path, index, value)

    def _check_call_summary(self, node, path: str, args: list) -> None:
        summary = self._summary_for(path)
        if summary is None or not summary.param_sinks:
            return
        for param_index, entries in summary.param_sinks.items():
            if param_index >= len(args):
                continue
            value = args[param_index]
            if not value.tainted or value.symbolic:
                continue
            for rule, arg_index, sink_loc, sink_path in entries:
                stepped = value.with_step(
                    FlowStep(StepKind.ARG_PASS, path, self.a._loc(node, self.info),
                             f"passed to {path} as argument {param_index}")
                )
                self._emit(node, rule, sink_path, arg_index, stepped,
                           interprocedural=True, sink_location=sink_loc)

    def _emit(
        self, node, rule: SinkRule, path: str, arg_index: int,
        value: TaintValue, interprocedural: bool = False,
        unresolved: bool = False, sink_location: Optional[Location] = None,
    ) -> None:
        sink_loc = sink_location or self.a._loc(node, self.info)
        blocked = value.is_blocked(rule.cwe)
        flow = list(value.steps) + [
            FlowStep(StepKind.SINK, path, sink_loc,
                     f"{arg_description(arg_index)} of {path}")
        ]
        confidence = value.confidence * rule.confidence
        if interprocedural:
            confidence *= 0.9
        if unresolved:
            confidence *= 0.6
        self.findings.append(
            TaintFinding(
                rule_id=rule.id,
                cwe=rule.cwe,
                category=rule.category,
                severity=rule.severity,
                title=rule.title,
                source=value.source_location or sink_loc,
                sink=sink_loc,
                flow=flow,
                sink_callee=path,
                sink_arg_index=arg_index,
                source_symbol=value.source_symbol,
                language=self.a.language,
                invariant=rule.invariant,
                confidence=round(confidence, 3),
                sanitizers_seen=sorted(
                    entry.split("@", 1)[0] for entry in value.sanitized_for
                ),
                suppressed_by=blocked,
                unresolved_source=unresolved,
            )
        )


def _assignable(rule: SinkRule) -> bool:
    """Whether a rule can be satisfied by an assignment rather than a call.

    An assignment has one value and no options, so a rule only applies if it
    names argument 0 and does not require a call option. Both halves were
    written after `js-ldap` fired on `url.search = paramValue` across the
    study corpus: the rule asks about argument 1 of a call and about a
    `filter` option, and an assignment has neither -- but the assignment path
    passed index 0 unconditionally and skipped the option check entirely, so
    every restriction the rule carried was bypassed on this one path.

    `js-xss-dom` (`el.innerHTML = tainted`) is the case this path exists for,
    and it satisfies both conditions.
    """
    return 0 in rule.arg_indices and not rule.requires_kwarg


def scan_js(source: str, path: str, language: str = "javascript") -> ScanOutcome:
    return JsAnalyzer(language).scan(source, path)
