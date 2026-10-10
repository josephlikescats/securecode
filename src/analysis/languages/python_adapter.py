"""Python taint analysis over the stdlib ``ast``.

The analysis is flow-sensitive within a function and summary-based across
functions. It tracks *where untrusted data entered* and *every step it took*,
because the fingerprint contract under study is defined over exactly those
two things and the detector it replaced supplied neither.

Deliberate limits, recorded rather than hidden:

* Containers are field-insensitive: tainting ``d["a"]`` taints ``d``.
* Validation guards (``if x not in ALLOWED: return``) are not interpreted,
  so a finding sanitised only by a guard is reported. This over-reports.
* Loops are approximated by two passes, not a fixpoint.
* Interprocedural propagation is depth-limited by ``MAX_ROUNDS``.
"""

from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass, field, replace
from typing import Optional

from src.analysis.ir import (
    FlowStep,
    Location,
    ScanOutcome,
    Severity,
    StepKind,
    TaintFinding,
    body_hash,
)
from src.analysis.rules import (
    PYTHON_RULES,
    RECEIVER,
    RuleSet,
    SinkRule,
    arg_description,
)

MAX_ROUNDS = 3


def dedupe_findings(findings: list[TaintFinding]) -> list[TaintFinding]:
    """Collapse duplicates, preferring a confirmed flow over an unresolved one.

    Shared with the JavaScript analyzer so both languages apply identical
    shadowing rules -- otherwise a cross-language churn comparison would be
    measuring a difference in deduplication.
    """
    confirmed = {
        (f.rule_id, f.sink.line, f.sink.col)
        for f in findings
        if not f.unresolved_source
    }
    seen: dict[tuple, TaintFinding] = {}
    for finding in findings:
        if (
            finding.unresolved_source
            and (finding.rule_id, finding.sink.line, finding.sink.col) in confirmed
        ):
            continue
        key = (
            finding.rule_id,
            finding.sink.line,
            finding.sink.col,
            finding.source.line if finding.source else -1,
            finding.source_symbol,
        )
        existing = seen.get(key)
        if existing is None or len(finding.flow) < len(existing.flow):
            seen[key] = finding
    return sorted(seen.values(), key=lambda f: (f.sink.line, f.rule_id))

# Calls that carry taint from their arguments into their result. Restricting
# propagation to this set, instead of "any call with a tainted argument",
# keeps the engine from inventing flows through unrelated helpers.
STR_PROPAGATORS = frozenset(
    {
        "str", "repr", "format", "join", "replace", "strip", "lstrip", "rstrip",
        "lower", "upper", "title", "capitalize", "encode", "decode", "split",
        "rsplit", "splitlines", "partition", "get", "pop", "read", "readline",
        "readlines", "decode", "unquote", "unquote_plus", "urlencode", "dumps",
        "loads", "json", "sub", "escape_once", "removeprefix", "removesuffix",
        "casefold", "zfill", "ljust", "rjust", "center", "expandtabs", "f",
    }
)

# Calls whose return value carries the taint of their arguments because the
# object they produce *is* the untrusted thing: an archive opened from a name
# supplied by a request is an untrusted archive. Kept to handle constructors,
# which is why it is matched on the full dotted path rather than the tail --
# `*.open` would wrongly taint every file handle in the program.
OBJECT_PROPAGATORS = frozenset(
    {
        "tarfile.open", "tarfile.TarFile", "zipfile.ZipFile",
        "shutil.unpack_archive", "gzip.open", "bz2.open", "lzma.open",
    }
)

BUILTIN_NAMES = frozenset(dir(builtins)) | {
    "__name__", "__file__", "__doc__", "__package__", "self", "cls",
}


def collect_bound_names(stmts: list, params: tuple = ()) -> set[str]:
    """Names bound in one scope.

    Nested function and class bodies are not entered -- they are separate
    scopes -- but their names are bound here. A name absent from this set is
    external to the scope, which is what distinguishes
    ``os.system(user_input)`` (origin unknown) from ``os.system(cmd)`` where
    ``cmd`` was assigned two lines earlier.
    """
    bound: set[str] = set(params)

    def add_target(target) -> None:
        if isinstance(target, ast.Name):
            bound.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                add_target(element)
        elif isinstance(target, ast.Starred):
            add_target(target.value)

    def scan_expr(node) -> None:
        # Walrus bindings and comprehension targets bind inside expressions.
        for sub in ast.walk(node):
            if isinstance(sub, ast.NamedExpr):
                add_target(sub.target)
            elif isinstance(sub, ast.comprehension):
                add_target(sub.target)

    def visit(node) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
            return
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                add_target(target)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            add_target(node.target)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    add_target(item.optional_vars)
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                bound.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bound.update(node.names)

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                scan_expr(child)
            else:
                visit(child)

    for stmt in stmts:
        if isinstance(stmt, ast.expr):
            scan_expr(stmt)
        else:
            visit(stmt)
    return bound


ROUTE_DECORATORS = (
    "route", "get", "post", "put", "delete", "patch", "websocket",
    "before_request", "errorhandler",
)


@dataclass
class TaintValue:
    """Abstract value: is this expression untrusted, and how did it get here?"""

    tainted: bool = False
    source_location: Optional[Location] = None
    source_symbol: str = ""
    steps: tuple[FlowStep, ...] = ()
    sanitized_for: frozenset[str] = frozenset()
    confidence: float = 1.0
    # Parameter indices of the enclosing function this value derives from,
    # used to build interprocedural summaries.
    from_params: frozenset[int] = frozenset()
    # True while the taint stands for "whatever the caller passes in", as
    # opposed to a source actually observed in this file.
    symbolic: bool = False

    @staticmethod
    def clean() -> "TaintValue":
        return TaintValue()

    def with_step(self, step: FlowStep) -> "TaintValue":
        return replace(self, steps=self.steps + (step,))

    def is_blocked(self, cwe: str) -> Optional[str]:
        """Return the sanitizer id that neutralises this flow, if any."""
        for entry in self.sanitized_for:
            sid, scope = entry.split("@", 1)
            if scope == "*" or scope == cwe:
                return sid
        return None


def merge(a: TaintValue, b: TaintValue) -> TaintValue:
    """Join two abstract values. Taint is the union; sanitisation the intersection."""
    if not a.tainted:
        return b
    if not b.tainted:
        return a
    first = a if len(a.steps) <= len(b.steps) else b
    return TaintValue(
        tainted=True,
        source_location=first.source_location,
        source_symbol=first.source_symbol,
        steps=first.steps,
        sanitized_for=a.sanitized_for & b.sanitized_for,
        confidence=max(a.confidence, b.confidence),
        from_params=a.from_params | b.from_params,
        symbolic=a.symbolic and b.symbolic,
    )


@dataclass
class FunctionInfo:
    qualname: str
    node: ast.AST
    lineno: int
    end_lineno: int
    params: list[str]
    body_text: str
    body_digest: str
    is_route: bool = False


# What a parameter reaches: the rule, the dangerous argument position, the
# location of the real sink, and the callee at that sink. The sink location is
# carried so a finding discovered through a call is reported where the danger
# actually is, in the callee, rather than at the call site.
ParamSink = tuple[SinkRule, int, Location, str]


@dataclass
class Summary:
    """What a function does with each of its parameters."""

    returns_params: frozenset[int] = frozenset()
    param_sinks: dict[int, list[ParamSink]] = field(default_factory=dict)


class PythonAnalyzer:
    def __init__(self, rules: RuleSet = PYTHON_RULES):
        self.rules = rules

    # -- entry point -------------------------------------------------------

    def scan(self, source: str, path: str) -> ScanOutcome:
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            return ScanOutcome(
                file=path, language="python", findings=[], parse_ok=False,
                error=f"SyntaxError: {exc.msg} at line {exc.lineno}",
                lines=len(source.splitlines()),
            )

        lines = source.splitlines()
        self.path = path
        self.source_lines = lines
        self.aliases = self._import_aliases(tree)
        self.functions = self._index_functions(tree, source)
        self.module_digest = body_hash(source, "python")
        self.module_bound = collect_bound_names(tree.body)

        # Round 0 establishes summaries with clean parameters; later rounds let
        # taint cross call boundaries. Findings from the final round are kept.
        self.summaries: dict[str, Summary] = {}
        findings: list[TaintFinding] = []
        for round_index in range(MAX_ROUNDS):
            findings = []
            new_summaries: dict[str, Summary] = {}
            for info in self.functions.values():
                collected, summary = self._analyze_function(info, round_index)
                findings.extend(collected)
                new_summaries[info.qualname] = summary
            findings.extend(self._analyze_module(tree))
            if new_summaries == self.summaries:
                self.summaries = new_summaries
                break
            self.summaries = new_summaries

        return ScanOutcome(
            file=path,
            language="python",
            findings=self._dedupe(findings),
            functions_seen=len(self.functions),
            lines=len(lines),
        )

    # -- indexing ----------------------------------------------------------

    def _import_aliases(self, tree: ast.AST) -> dict[str, str]:
        """Map local names to their fully-qualified origin."""
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    aliases[alias.asname or alias.name.split(".")[0]] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    aliases[local] = f"{node.module}.{alias.name}"
        return aliases

    def _index_functions(self, tree: ast.AST, source: str) -> dict[str, FunctionInfo]:
        out: dict[str, FunctionInfo] = {}

        def walk(node: ast.AST, prefix: str) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualname = f"{prefix}{child.name}"
                    text = ast.get_source_segment(source, child) or ""
                    args = child.args
                    params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
                    if args.vararg:
                        params.append(args.vararg.arg)
                    if args.kwarg:
                        params.append(args.kwarg.arg)
                    out[qualname] = FunctionInfo(
                        qualname=qualname,
                        node=child,
                        lineno=child.lineno,
                        end_lineno=getattr(child, "end_lineno", child.lineno),
                        params=params,
                        body_text=text,
                        body_digest=body_hash(text, "python"),
                        is_route=self._is_route(child),
                    )
                    walk(child, qualname + ".")
                elif isinstance(child, ast.ClassDef):
                    walk(child, f"{prefix}{child.name}.")

        walk(tree, "")
        return out

    def _is_route(self, node: ast.AST) -> bool:
        """Does a decorator mark this as an HTTP entry point?"""
        for dec in getattr(node, "decorator_list", []):
            target = dec.func if isinstance(dec, ast.Call) else dec
            path = self._access_path(target)
            if path and path.split(".")[-1] in ROUTE_DECORATORS:
                return True
        return False

    # -- name resolution ---------------------------------------------------

    def _access_path(self, node: ast.AST) -> Optional[str]:
        """Dotted access path for a Name/Attribute/Subscript chain."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._access_path(node.value)
            return f"{base}.{node.attr}" if base else None
        if isinstance(node, ast.Subscript):
            return self._access_path(node.value)
        if isinstance(node, ast.Call):
            return self._access_path(node.func)
        return None

    def _loc(self, node: ast.AST, info: Optional[FunctionInfo]) -> Location:
        return Location(
            file=self.path,
            line=getattr(node, "lineno", 0),
            col=getattr(node, "col_offset", 0),
            end_line=getattr(node, "end_lineno", None),
            end_col=getattr(node, "end_col_offset", None),
            function=info.qualname if info else "<module>",
            offset_in_function=(
                getattr(node, "lineno", 0) - info.lineno if info else None
            ),
            function_body_hash=info.body_digest if info else self.module_digest,
        )

    # -- analysis ----------------------------------------------------------

    def _analyze_module(self, tree: ast.AST) -> list[TaintFinding]:
        """Module-scope statements, excluding function and class bodies."""
        body = [
            n for n in tree.body
            if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        ctx = _Context(self, None)
        ctx.run_block(body)
        return ctx.findings

    def _analyze_function(
        self, info: FunctionInfo, round_index: int
    ) -> tuple[list[TaintFinding], Summary]:
        ctx = _Context(self, info)
        if info.is_route:
            # Every parameter of an HTTP entry point is attacker-controlled.
            for index, name in enumerate(info.params):
                if name in ("self", "cls"):
                    continue
                loc = self._loc(info.node, info)
                ctx.env[name] = TaintValue(
                    tainted=True,
                    source_location=loc,
                    source_symbol=name,
                    steps=(
                        FlowStep(StepKind.SOURCE, name, loc,
                                 "HTTP route parameter"),
                    ),
                    from_params=frozenset({index}),
                )
        elif round_index > 0:
            # Parameters are symbolically tainted so the summary records which
            # of them reach a sink; such findings are reported at the call site,
            # not here, so they are collected separately.
            param_loc = self._loc(info.node, info)
            for index, name in enumerate(info.params):
                if name in ("self", "cls"):
                    continue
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

        ctx.run_block(info.node.body)
        summary = Summary(
            returns_params=frozenset(ctx.returned_params),
            param_sinks=ctx.param_sinks,
        )
        return ctx.findings, summary

    def _dedupe(self, findings: list[TaintFinding]) -> list[TaintFinding]:
        return dedupe_findings(findings)


class _Context:
    """Per-function abstract interpretation state."""

    def __init__(self, analyzer: PythonAnalyzer, info: Optional[FunctionInfo]):
        self.a = analyzer
        self.info = info
        self.env: dict[str, TaintValue] = {}
        self.findings: list[TaintFinding] = []
        # Keyed by id(node); the context does not outlive the tree it walks.
        self._eval_cache: dict[int, TaintValue] = {}
        self.returned_params: set[int] = set()
        self.param_sinks: dict[int, list[ParamSink]] = {}
        self.symbolic_params = False
        self.bound: set[str] = set(BUILTIN_NAMES)
        self.bound |= getattr(analyzer, "module_bound", set())
        self.bound |= set(getattr(analyzer, "aliases", {}))
        if info is not None:
            self.bound |= collect_bound_names(
                list(info.node.body), tuple(info.params)
            )

    # -- statements --------------------------------------------------------

    def run_block(self, body: list[ast.stmt]) -> None:
        for stmt in body:
            self.run_stmt(stmt)

    def run_stmt(self, node: ast.stmt) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # indexed and analysed separately

        if isinstance(node, ast.Assign):
            value = self.eval(node.value)
            for target in node.targets:
                self.bind(target, value)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self.bind(node.target, self.eval(node.value))
        elif isinstance(node, ast.AugAssign):
            current = self.lookup(node.target)
            incoming = self.eval(node.value)
            combined = merge(current, incoming)
            if combined.tainted:
                combined = combined.with_step(
                    FlowStep(StepKind.CONCAT, self._name_of(node.target),
                             self.a._loc(node, self.info), "augmented assignment")
                )
            self.bind(node.target, combined)
        elif isinstance(node, ast.Expr):
            self.eval(node.value)
        elif isinstance(node, ast.Return):
            if node.value is not None:
                value = self.eval(node.value)
                self.returned_params |= value.from_params
        elif isinstance(node, ast.If):
            self.eval(node.test)
            self.run_branches([node.body, node.orelse])
        elif isinstance(node, (ast.While,)):
            self.eval(node.test)
            self.run_loop(node.body)
            self.run_block(node.orelse)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            iter_value = self.eval(node.iter)
            if iter_value.tainted:
                self.bind(
                    node.target,
                    iter_value.with_step(
                        FlowStep(StepKind.INDEX, self._name_of(node.target),
                                 self.a._loc(node, self.info), "loop iteration")
                    ),
                )
            self.run_loop(node.body)
            self.run_block(node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.eval(item.context_expr)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, value)
            self.run_block(node.body)
        elif isinstance(node, ast.Try):
            self.run_block(node.body)
            for handler in node.handlers:
                self.run_block(handler.body)
            self.run_block(node.orelse)
            self.run_block(node.finalbody)
        elif isinstance(node, (ast.Raise, ast.Assert, ast.Delete)):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.eval(child)
        # Import/Pass/Global/Nonlocal/Break/Continue carry no taint.

    def run_branches(self, blocks: list[list[ast.stmt]]) -> None:
        """Analyse alternative blocks and join their environments."""
        base = dict(self.env)
        results: list[dict[str, TaintValue]] = []
        for block in blocks:
            self.env = dict(base)
            self.run_block(block)
            results.append(self.env)
        joined = dict(base)
        for env in results:
            for name, value in env.items():
                joined[name] = merge(joined.get(name, TaintValue.clean()), value)
        self.env = joined

    def run_loop(self, body: list[ast.stmt]) -> None:
        """Two passes approximate loop-carried taint without a full fixpoint."""
        before = dict(self.env)
        self.run_block(body)
        if self.env != before:
            self.run_block(body)

    # -- binding -----------------------------------------------------------

    def _name_of(self, target: ast.AST) -> str:
        return self.a._access_path(target) or "<expr>"

    def bind(self, target: ast.AST, value: TaintValue) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind(element, value)
            return
        name = self._name_of(target)
        if value.tainted:
            value = value.with_step(
                FlowStep(StepKind.ASSIGN, name, self.a._loc(target, self.info),
                         "assignment")
            )
        self.env[name] = value

    def lookup(self, node: ast.AST) -> TaintValue:
        name = self._name_of(node)
        if name in self.env:
            return self.env[name]
        # A tainted container taints its members: req -> req.query -> req.query.id
        for known, value in self.env.items():
            if value.tainted and name.startswith(known + "."):
                return value
        return TaintValue.clean()

    # -- expressions -------------------------------------------------------

    def eval(self, node: Optional[ast.expr]) -> TaintValue:
        if node is None:
            return TaintValue.clean()

        # Memoised because a receiver is evaluated once as part of the
        # expression and again when a sink rule asks about it. Evaluating a
        # call emits findings, so a second pass over the same node would
        # report the inner call twice.
        cached = self._eval_cache.get(id(node))
        if cached is not None:
            return cached
        value = self._eval(node)
        self._eval_cache[id(node)] = value
        return value

    def _eval(self, node: ast.expr) -> TaintValue:

        if isinstance(node, ast.Constant):
            return TaintValue.clean()

        if isinstance(node, ast.Name):
            path = self.a._access_path(node)
            rule = self.a.rules.source_for(path) if path else None
            if rule and path not in self.env:
                return self._source_value(node, path, rule)
            value = self.lookup(node)
            if value.tainted or node.id in self.bound:
                return value
            return self._external_value(node, node.id)

        if isinstance(node, ast.Attribute):
            path = self.a._access_path(node)
            if path:
                rule = self.a.rules.source_for(path)
                if rule:
                    return self._source_value(node, path, rule)
            inner = self.lookup(node)
            if inner.tainted:
                return inner.with_step(
                    FlowStep(StepKind.ATTRIBUTE, node.attr,
                             self.a._loc(node, self.info), "attribute read")
                )
            return self.eval(node.value) if not isinstance(node.value, ast.Name) else inner

        if isinstance(node, ast.Subscript):
            path = self.a._access_path(node)
            if path:
                rule = self.a.rules.source_for(path)
                if rule:
                    return self._source_value(node, path, rule)
            base = self.eval(node.value)
            if base.tainted:
                return base.with_step(
                    FlowStep(StepKind.INDEX, path or "<expr>",
                             self.a._loc(node, self.info), "subscript read")
                )
            return TaintValue.clean()

        if isinstance(node, ast.BinOp):
            left, right = self.eval(node.left), self.eval(node.right)
            combined = merge(left, right)
            if not combined.tainted:
                return combined
            kind = StepKind.FORMAT if isinstance(node.op, ast.Mod) else StepKind.CONCAT
            return combined.with_step(
                FlowStep(kind, type(node.op).__name__.lower(),
                         self.a._loc(node, self.info), "binary operation")
            )

        if isinstance(node, ast.JoinedStr):
            value = TaintValue.clean()
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    value = merge(value, self.eval(part.value))
            if value.tainted:
                return value.with_step(
                    FlowStep(StepKind.FORMAT, "fstring",
                             self.a._loc(node, self.info), "f-string interpolation")
                )
            return value

        if isinstance(node, ast.FormattedValue):
            return self.eval(node.value)

        if isinstance(node, ast.IfExp):
            self.eval(node.test)
            return merge(self.eval(node.body), self.eval(node.orelse))

        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            value = TaintValue.clean()
            for element in node.elts:
                value = merge(value, self.eval(element))
            return value

        if isinstance(node, ast.Dict):
            value = TaintValue.clean()
            for element in list(node.keys) + list(node.values):
                if element is not None:
                    value = merge(value, self.eval(element))
            return value

        if isinstance(node, ast.Starred):
            return self.eval(node.value)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            for gen in node.generators:
                self.bind(gen.target, self.eval(gen.iter))
            return self.eval(node.elt)

        if isinstance(node, ast.DictComp):
            for gen in node.generators:
                self.bind(gen.target, self.eval(gen.iter))
            return merge(self.eval(node.key), self.eval(node.value))

        if isinstance(node, (ast.Await,)):
            return self.eval(node.value)

        if isinstance(node, (ast.Compare, ast.BoolOp, ast.UnaryOp)):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.eval(child)
            return TaintValue.clean()

        if isinstance(node, ast.Call):
            return self.eval_call(node)

        return TaintValue.clean()

    def _source_value(self, node: ast.AST, path: str, rule) -> TaintValue:
        loc = self.a._loc(node, self.info)
        return TaintValue(
            tainted=True,
            source_location=loc,
            source_symbol=path,
            steps=(FlowStep(StepKind.SOURCE, path, loc, rule.description),),
            confidence=rule.confidence,
        )

    def _external_value(self, node: ast.AST, name: str) -> TaintValue:
        """A name with no binding in any enclosing scope.

        Treated exactly like an unresolved parameter: possibly attacker
        controlled, possibly not, so it is reported but marked symbolic and
        discounted. Resolving it would need whole-program analysis.
        """
        loc = self.a._loc(node, self.info)
        return TaintValue(
            tainted=True,
            source_location=loc,
            source_symbol=f"external {name}",
            steps=(
                FlowStep(StepKind.SOURCE, name, loc,
                         "name is not bound in this file"),
            ),
            symbolic=True,
        )

    def eval_call(self, node: ast.Call) -> TaintValue:
        path = self.a._access_path(node.func) or ""
        tail = path.split(".")[-1]

        args = [self.eval(arg) for arg in node.args]
        kwargs = {kw.arg: self.eval(kw.value) for kw in node.keywords if kw.arg}

        # Some sinks are dangerous because of the object they are called on,
        # not an argument: tarfile.open(untrusted).extractall("/srv") carries
        # the taint in the receiver while every argument is a constant. A rule
        # asks for it with index RECEIVER.
        receiver = (
            self.eval(node.func.value)
            if isinstance(node.func, ast.Attribute)
            else None
        )

        # A source expressed as a call: input(), request.args.get("x")
        source_rule = self.a.rules.source_for(path)
        if source_rule:
            return self._source_value(node, path, source_rule)

        # Sinks are checked before sanitisation so that a sanitised flow is
        # recorded as suppressed rather than silently dropped.
        for rule in self.a.rules.sinks_for(path):
            self._check_sink(node, rule, path, args, kwargs, receiver)

        # Interprocedural: a tainted argument entering a function that carries
        # it to a sink is a finding at this call site.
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

        receiver = (
            self.eval(node.func.value) if isinstance(node.func, ast.Attribute)
            else TaintValue.clean()
        )

        if path in OBJECT_PROPAGATORS:
            value = TaintValue.clean()
            for arg in args:
                value = merge(value, arg)
            if value.tainted:
                return value.with_step(
                    FlowStep(StepKind.CALL_RETURN, path,
                             self.a._loc(node, self.info), "opened from untrusted input")
                )
            return value

        if tail in STR_PROPAGATORS:
            value = receiver
            for arg in args:
                value = merge(value, arg)
            for arg in kwargs.values():
                value = merge(value, arg)
            if value.tainted:
                return value.with_step(
                    FlowStep(StepKind.CALL_RETURN, tail,
                             self.a._loc(node, self.info), "string operation")
                )
            return value

        # A local function that returns one of its parameters propagates taint.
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
                FlowStep(StepKind.CALL_RETURN, tail,
                         self.a._loc(node, self.info), "method on tainted receiver")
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

    # -- sink checking -----------------------------------------------------

    def _check_sink(
        self,
        node: ast.Call,
        rule: SinkRule,
        path: str,
        args: list[TaintValue],
        kwargs: dict[str, TaintValue],
        receiver: Optional[TaintValue] = None,
    ) -> None:
        keyword_names = {kw.arg for kw in node.keywords if kw.arg}

        if rule.requires_kwarg:
            # e.g. subprocess.run(cmd) is safe; shell=True makes it a sink.
            enabled = False
            for kw in node.keywords:
                if kw.arg in rule.requires_kwarg:
                    enabled = not (
                        isinstance(kw.value, ast.Constant) and not kw.value.value
                    )
            if not enabled:
                return

        if rule.safe_kwarg and keyword_names & set(rule.safe_kwarg):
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
                # Record in the summary so a caller that supplies a real source
                # gets the confirmed finding...
                sink_loc = self.a._loc(node, self.info)
                for param_index in value.from_params:
                    self.param_sinks.setdefault(param_index, []).append(
                        (rule, index, sink_loc, path)
                    )
                # ...and also report it here, because the caller may simply not
                # be in this file. Shadowed later if a confirmed flow appears.
                self._emit(node, rule, path, index, value, unresolved=True)
                continue

            self._emit(node, rule, path, index, value)

    def _check_call_summary(
        self, node: ast.Call, path: str, args: list[TaintValue]
    ) -> None:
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
                    FlowStep(StepKind.ARG_PASS, path,
                             self.a._loc(node, self.info),
                             f"passed to {path} as argument {param_index}")
                )
                self._emit(node, rule, sink_path, arg_index, stepped,
                           interprocedural=True, sink_location=sink_loc)

    def _emit(
        self,
        node: ast.Call,
        rule: SinkRule,
        path: str,
        arg_index: int,
        value: TaintValue,
        interprocedural: bool = False,
        unresolved: bool = False,
        sink_location: Optional[Location] = None,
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
                language="python",
                invariant=rule.invariant,
                confidence=round(confidence, 3),
                sanitizers_seen=sorted(
                    entry.split("@", 1)[0] for entry in value.sanitized_for
                ),
                suppressed_by=blocked,
                unresolved_source=unresolved,
            )
        )


def scan_python(source: str, path: str) -> ScanOutcome:
    return PythonAnalyzer().scan(source, path)
