"""Source, sink and sanitizer catalogue.

Rules match *resolved access paths* produced by a language adapter -- e.g.
``os.system``, ``cursor.execute``, ``request.args.get`` -- not raw text. A
rule therefore cannot fire on a line that merely mentions a name inside a
comment or a string, which is the failure mode of the regex detector this
replaces.

Sink rules name the argument positions that are dangerous. That distinction
is what lets the engine tell a concatenated query (taint in argument 0,
vulnerable) from a parameterised one (taint in argument 1, safe) -- the exact
edit the study treats as a genuine fix.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterable, Optional

from src.analysis.ir import Severity


def matches(pattern: str, path: str) -> bool:
    """Match an access path against a rule pattern.

    ``os.system``   exact dotted path
    ``*.execute``   any receiver, final attribute ``execute``
    ``request.*``   any path rooted at ``request``
    """
    if pattern == path:
        return True
    if pattern.startswith("*."):
        tail = pattern[2:]
        return path == tail or path.endswith("." + tail)
    if pattern.endswith(".*"):
        head = pattern[:-2]
        return path == head or path.startswith(head + ".")
    return False


def match_any(patterns: tuple[str, ...], path: str) -> bool:
    return any(matches(p, path) for p in patterns)


@dataclass(frozen=True)
class SourceRule:
    id: str
    patterns: tuple[str, ...]
    description: str
    confidence: float = 1.0


# An arg index meaning "the object this method was called on" rather than a
# positional argument. Used where the taint is the receiver: an archive opened
# from untrusted bytes is dangerous however constant extractall's arguments are.
RECEIVER = -1


def arg_description(index: int) -> str:
    """How an argument position is named in text a developer reads.

    ``RECEIVER`` is an internal sentinel, not a position. Printing it raw
    gives "argument -1", which reads as a bug in the scanner rather than as
    the fact that the dangerous value is the object being called on.
    """
    return "the receiver" if index == RECEIVER else f"argument {index}"


@dataclass(frozen=True)
class SinkRule:
    id: str
    patterns: tuple[str, ...]
    arg_indices: tuple[int, ...]
    cwe: str
    category: str
    severity: Severity
    title: str
    invariant: str
    # Keyword that must be truthy for the sink to be dangerous, e.g. shell=True.
    requires_kwarg: tuple[str, ...] = ()
    # Keyword whose presence makes the call safe, e.g. yaml.load(Loader=SafeLoader).
    safe_kwarg: tuple[str, ...] = ()
    confidence: float = 1.0
    # Where this rule came from. "builtin" for the hand-written catalogue in
    # this file; "authored" for the data-file rules we wrote; "codeql-mad" for
    # rows imported from GitHub's MIT-licensed Models-as-Data files. Carried
    # so `securecode rules` can attribute every rule and so a licence notice
    # can be generated from the catalogue rather than maintained by hand.
    provenance: str = "builtin"


@dataclass(frozen=True)
class SanitizerRule:
    id: str
    patterns: tuple[str, ...]
    # CWEs this neutralises; an empty tuple means it neutralises every flow.
    cwes: tuple[str, ...] = ()
    description: str = ""

    def neutralises(self, cwe: str) -> bool:
        return not self.cwes or cwe in self.cwes


# --------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------

PYTHON_SOURCES: tuple[SourceRule, ...] = (
    SourceRule(
        "flask-request",
        (
            "request.args.*", "request.form.*", "request.values.*",
            "request.json.*", "request.data", "request.cookies.*",
            "request.headers.*", "request.files.*", "request.get_json",
            "flask.request.*",
        ),
        "Flask/Werkzeug request data",
    ),
    SourceRule(
        "django-request",
        ("request.GET.*", "request.POST.*", "request.body", "request.META.*"),
        "Django request data",
    ),
    SourceRule(
        "stdin",
        ("input", "sys.stdin.read", "sys.stdin.readline"),
        "Process stdin",
    ),
    SourceRule("argv", ("sys.argv.*",), "Command-line arguments"),
    SourceRule(
        "environ",
        ("os.environ.*", "os.getenv"),
        "Process environment",
        confidence=0.6,
    ),
    SourceRule("socket", ("*.recv",), "Network socket read", confidence=0.8),
)

PYTHON_SINKS: tuple[SinkRule, ...] = (
    SinkRule(
        "py-sqli",
        ("*.execute", "*.executemany", "*.executescript", "*.raw", "sqlalchemy.text"),
        (0,), "CWE-89", "injection", Severity.CRITICAL,
        "SQL injection",
        "Untrusted input must remain query data and must not alter SQL structure.",
    ),
    SinkRule(
        "py-cmdi-system",
        ("os.system", "os.popen", "os.execv", "os.execve"),
        (0,), "CWE-78", "injection", Severity.CRITICAL,
        "OS command injection",
        "Untrusted input must not be interpreted as shell syntax or commands.",
    ),
    SinkRule(
        "py-cmdi-subprocess",
        ("subprocess.call", "subprocess.run", "subprocess.Popen",
         "subprocess.check_output", "subprocess.check_call"),
        (0,), "CWE-78", "injection", Severity.CRITICAL,
        "OS command injection via shell",
        "Untrusted input must not be interpreted as shell syntax or commands.",
        requires_kwarg=("shell",),
    ),
    SinkRule(
        "py-code-exec",
        ("eval", "exec", "compile"),
        (0,), "CWE-95", "injection", Severity.CRITICAL,
        "Dynamic code evaluation",
        "Untrusted input must never be evaluated as program code.",
    ),
    SinkRule(
        "py-deserialize",
        ("pickle.load", "pickle.loads", "marshal.load", "marshal.loads",
         "dill.loads", "jsonpickle.decode"),
        (0,), "CWE-502", "deserialization", Severity.CRITICAL,
        "Unsafe deserialization",
        "Serialized input must not be able to instantiate arbitrary objects.",
    ),
    SinkRule(
        "py-yaml",
        ("yaml.load",),
        (0,), "CWE-502", "deserialization", Severity.HIGH,
        "Unsafe YAML deserialization",
        "Serialized input must not be able to instantiate arbitrary objects.",
        safe_kwarg=("Loader", "loader"),
    ),
    SinkRule(
        "py-path",
        ("open", "io.open", "os.remove", "os.unlink", "shutil.rmtree",
         "flask.send_file", "send_file"),
        (0,), "CWE-22", "path_traversal", Severity.HIGH,
        "Path traversal",
        "Resolved paths must stay inside the approved base directory.",
    ),
    SinkRule(
        "py-ssrf",
        ("requests.get", "requests.post", "requests.put", "requests.delete",
         "urllib.request.urlopen", "httpx.get"),
        (0,), "CWE-918", "ssrf", Severity.HIGH,
        "Server-side request forgery",
        "Request targets must be restricted to an approved destination set.",
    ),
    SinkRule(
        "py-xss",
        ("flask.Markup", "markupsafe.Markup", "Markup",
         "render_template_string", "flask.render_template_string"),
        (0,), "CWE-79", "xss", Severity.HIGH,
        "Cross-site scripting",
        "Untrusted input must be escaped before reaching an HTML sink.",
    ),

    # ------------------------------------------------------------------
    # Added after a coverage probe: the analysis was sound on the classes
    # it modelled and silent on these, because a sink it does not know is
    # a sink it cannot reach. Each one is a real class with a documented
    # CWE, not a guess at what might be dangerous.
    # ------------------------------------------------------------------
    SinkRule(
        "py-ssti",
        ("jinja2.Template", "Template", "jinja2.from_string",
         "mako.template.Template", "django.template.Template"),
        (0,), "CWE-1336", "ssti", Severity.CRITICAL,
        "Server-side template injection",
        "A template body must be program text, never a value from a request.",
    ),
    SinkRule(
        "py-xxe",
        ("etree.fromstring", "etree.parse", "lxml.etree.fromstring",
         "lxml.etree.parse", "xml.etree.ElementTree.fromstring",
         "xml.dom.minidom.parseString", "xml.sax.parseString"),
        (0,), "CWE-611", "xxe", Severity.HIGH,
        "XML external entity expansion",
        "An XML parser must not resolve entities declared by untrusted input.",
        # lxml takes a parser= whose resolve_entities can be turned off; the
        # presence of an explicit parser is treated as deliberate handling.
        safe_kwarg=("parser",),
    ),
    SinkRule(
        "py-ldap",
        ("*.search_s", "*.search_st", "*.search_ext_s", "ldap.filter.filter_format"),
        (0, 2), "CWE-90", "injection", Severity.HIGH,
        "LDAP injection",
        "Untrusted input must not alter the structure of an LDAP filter.",
    ),
    SinkRule(
        "py-archive",
        ("*.extractall", "*.extract"),
        (RECEIVER, 0), "CWE-22", "path_traversal", Severity.HIGH,
        "Archive extraction outside the target directory",
        "Entry names in an archive must be confined to the extraction root.",
        # Python 3.12 added filter=; 'data' refuses absolute and parent paths.
        safe_kwarg=("filter", "members"),
    ),
    SinkRule(
        "py-path-write",
        ("shutil.move", "shutil.copy", "shutil.copyfile", "shutil.copytree",
         "os.rename", "os.replace", "os.mkdir", "os.makedirs", "os.rmdir"),
        (0, 1), "CWE-22", "path_traversal", Severity.HIGH,
        "Path traversal",
        "Resolved paths must stay inside the approved base directory.",
    ),
    SinkRule(
        "py-redirect",
        ("flask.redirect", "redirect", "django.shortcuts.redirect",
         "HttpResponseRedirect"),
        (0,), "CWE-601", "open_redirect", Severity.MEDIUM,
        "Open redirect",
        "A redirect target must be restricted to an approved destination set.",
    ),
)

PYTHON_SANITIZERS: tuple[SanitizerRule, ...] = (
    SanitizerRule(
        "cast-numeric",
        ("int", "float", "bool", "len", "abs", "round"),
        (),
        "Numeric coercion destroys injectable structure",
    ),
    SanitizerRule("uuid", ("uuid.UUID",), (), "UUID parsing rejects arbitrary text"),
    SanitizerRule(
        "shlex-quote",
        ("shlex.quote", "pipes.quote"),
        ("CWE-78",),
        "Shell metacharacter quoting",
    ),
    SanitizerRule(
        "html-escape",
        ("html.escape", "markupsafe.escape", "bleach.clean", "cgi.escape"),
        ("CWE-79",),
        "HTML entity escaping",
    ),
    SanitizerRule(
        "secure-filename",
        ("werkzeug.utils.secure_filename", "secure_filename"),
        ("CWE-22",),
        "Filename component stripping",
    ),
    SanitizerRule(
        "sql-identifier-allowlist",
        ("psycopg2.sql.Identifier", "sql.Identifier"),
        ("CWE-89",),
        "Adapter-quoted SQL identifier",
    ),
)


# --------------------------------------------------------------------------
# JavaScript / TypeScript
# --------------------------------------------------------------------------

JS_SOURCES: tuple[SourceRule, ...] = (
    SourceRule(
        "express-request",
        ("req.query.*", "req.body.*", "req.params.*", "req.headers.*",
         "req.cookies.*", "request.query.*", "request.body.*", "request.params.*"),
        "Express request data",
    ),
    SourceRule("process-argv", ("process.argv.*",), "Command-line arguments"),
    SourceRule(
        "process-env", ("process.env.*",), "Process environment", confidence=0.6
    ),
    SourceRule(
        "dom-input",
        ("location.search", "location.hash", "location.href",
         "document.location.*", "window.location.*", "document.referrer"),
        "Browser-controlled location data",
    ),
    SourceRule("url-param", ("*.searchParams.get",), "Parsed URL parameter"),
)

JS_SINKS: tuple[SinkRule, ...] = (
    SinkRule(
        "js-sqli",
        ("*.query", "*.execute", "knex.raw", "sequelize.query"),
        (0,), "CWE-89", "injection", Severity.CRITICAL,
        "SQL injection",
        "Untrusted input must remain query data and must not alter SQL structure.",
    ),
    SinkRule(
        "js-cmdi",
        ("child_process.exec", "child_process.execSync", "cp.exec",
         "cp.execSync", "exec", "execSync"),
        (0,), "CWE-78", "injection", Severity.CRITICAL,
        "OS command injection",
        "Untrusted input must not be interpreted as shell syntax or commands.",
    ),
    SinkRule(
        "js-code-exec",
        ("eval", "Function", "vm.runInNewContext", "vm.runInThisContext"),
        (0,), "CWE-95", "injection", Severity.CRITICAL,
        "Dynamic code evaluation",
        "Untrusted input must never be evaluated as program code.",
    ),
    SinkRule(
        "js-xss-dom",
        ("*.innerHTML", "*.outerHTML", "document.write", "document.writeln",
         "*.insertAdjacentHTML"),
        (0,), "CWE-79", "xss", Severity.HIGH,
        "Cross-site scripting via DOM sink",
        "Untrusted input must be escaped before reaching an HTML sink.",
    ),
    SinkRule(
        # React's primary XSS sink. Not a call and not an assignment -- it is
        # a JSX attribute, so it needs its own case in the JS adapter.
        "js-xss-react",
        ("dangerouslySetInnerHTML",),
        (0,), "CWE-79", "xss", Severity.HIGH,
        "Cross-site scripting via React dangerouslySetInnerHTML",
        "Untrusted input must be sanitised to a safe subset before being "
        "injected as raw HTML.",
    ),
    SinkRule(
        # The read family. Writes moved to js-path-write below, so that one
        # call cannot match two rules and report the same flow twice. The
        # patterns are receiver-agnostic because the same functions arrive
        # under fs, fs.promises, fsp and fs-extra.
        "js-path",
        ("*.readFile", "*.readFileSync", "*.createReadStream", "*.sendFile",
         "*.download"),
        (0,), "CWE-22", "path_traversal", Severity.HIGH,
        "Path traversal",
        "Resolved paths must stay inside the approved base directory.",
    ),
    SinkRule(
        "js-ssrf",
        ("axios.get", "axios.post", "fetch", "http.get", "https.get",
         "superagent.get"),
        (0,), "CWE-918", "ssrf", Severity.HIGH,
        "Server-side request forgery",
        "Request targets must be restricted to an approved destination set.",
    ),
    SinkRule(
        "js-redirect",
        ("*.redirect",),
        (0,), "CWE-601", "open_redirect", Severity.MEDIUM,
        "Open redirect",
        "Redirect targets must be restricted to an approved destination set.",
    ),

    # ------------------------------------------------------------------
    # The classes the Python catalogue gained from the coverage probe, in
    # their JavaScript forms. Each is a class the engine could already
    # reach a flow for and had no sink to land on, so it answered "no
    # findings" with confidence.
    #
    # Two Python classes have no entry here on purpose:
    #   * Deserialisation of YAML -- js-yaml's `load` was dangerous in v3
    #     and is safe in v4, and the version is not visible from the call
    #     site. Flagging it would be a guess about a dependency range.
    #   * NoSQL/Mongo injection -- the sink is `collection.find`, which is
    #     indistinguishable at the access-path level from
    #     `Array.prototype.find`. A rule here would fire on ordinary array
    #     code. It needs type information the engine does not have.
    # Both are stated in tests/test_rule_coverage_js.py as known gaps,
    # because a silent gap is how the previous catalogue got here.
    # ------------------------------------------------------------------
    SinkRule(
        "js-ssti",
        ("handlebars.compile", "Handlebars.compile", "hbs.compile",
         "ejs.render", "ejs.compile", "pug.render", "pug.compile",
         "nunjucks.renderString", "mustache.render", "Mustache.render",
         "_.template", "lodash.template"),
        # Argument 0 only: every one of these takes the template text first
        # and the data second, so `ejs.render(TEMPLATE, {name: req.query.n})`
        # is the safe shape and does not fire.
        (0,), "CWE-1336", "ssti", Severity.CRITICAL,
        "Server-side template injection",
        "A template body must be program text, never a value from a request.",
    ),
    SinkRule(
        "js-xxe",
        ("libxmljs.parseXml", "libxmljs.parseXmlString",
         "libxmljs2.parseXml", "libxmljs2.parseXmlString"),
        (0,), "CWE-611", "xxe", Severity.HIGH,
        "XML external entity expansion",
        "An XML parser must not resolve entities declared by untrusted input.",
        # Unlike lxml, libxmljs does not expand external entities unless it is
        # asked to. The dangerous call is the one that opts in, so the option
        # is what makes this a sink at all.
        requires_kwarg=("noent", "replaceEntities"),
    ),
    SinkRule(
        "js-ldap",
        ("*.search",),
        # Argument 1 only, and only when the options object actually carries a
        # `filter` key. Both restrictions are load-bearing, and the second one
        # was added after this rule fired 15 times on the study corpus without
        # once finding LDAP: the hits were jQuery UI's own
        # `this.search(value, event)`, which has an argument 1 and nothing to
        # do with a directory server. `filter` is the shape of the real sink
        # (`client.search(base, {filter, scope})`), so requiring it is a
        # structural test rather than a guess at what the receiver is called.
        #
        # The cost is stated rather than hidden: an options object built
        # elsewhere and passed in by name does not fire. That is a miss, and a
        # miss is the right side to err on for a rule that would otherwise
        # flag ordinary UI code as an injection.
        (1,), "CWE-90", "injection", Severity.HIGH,
        "LDAP injection",
        "Untrusted input must not alter the structure of an LDAP filter.",
        requires_kwarg=("filter",),
    ),
    SinkRule(
        "js-archive",
        ("*.extractAllTo", "*.extractEntryTo", "tar.x", "tar.extract",
         "unzipper.Extract"),
        (RECEIVER, 0), "CWE-22", "path_traversal", Severity.HIGH,
        "Archive extraction outside the target directory",
        "Entry names in an archive must be confined to the extraction root.",
        # node-tar's filter/onentry hooks are the documented place to reject
        # an entry; their presence is treated as deliberate handling.
        safe_kwarg=("filter", "onentry"),
    ),
    SinkRule(
        "js-path-write",
        ("*.writeFile", "*.writeFileSync", "*.appendFile", "*.appendFileSync",
         "*.createWriteStream", "*.outputFile", "*.outputFileSync",
         "*.rename", "*.renameSync", "*.copyFile", "*.copyFileSync",
         "*.unlink", "*.unlinkSync", "*.rm", "*.rmSync",
         "*.rmdir", "*.rmdirSync", "*.mkdir", "*.mkdirSync"),
        (0, 1), "CWE-22", "path_traversal", Severity.HIGH,
        "Path traversal",
        "Resolved paths must stay inside the approved base directory.",
    ),
    SinkRule(
        "js-deserialize",
        ("*.unserialize", "funcster.deepDeserialize"),
        (0,), "CWE-502", "deserialization", Severity.CRITICAL,
        "Unsafe deserialization",
        "A serialised payload from an untrusted source must not be able to "
        "name code to run.",
    ),
)

JS_SANITIZERS: tuple[SanitizerRule, ...] = (
    SanitizerRule(
        "cast-numeric",
        ("parseInt", "parseFloat", "Number", "BigInt"),
        (),
        "Numeric coercion destroys injectable structure",
    ),
    SanitizerRule(
        "js-escape-html",
        ("escapeHtml", "escape_html", "he.encode", "sanitizeHtml",
         "DOMPurify.sanitize", "validator.escape"),
        ("CWE-79",),
        "HTML entity escaping",
    ),
    SanitizerRule(
        "js-shell-quote",
        ("shellQuote", "shell_quote", "shellescape"),
        ("CWE-78",),
        "Shell metacharacter quoting",
    ),
    SanitizerRule(
        "js-path-basename",
        ("path.basename", "sanitizeFilename", "sanitize_filename"),
        ("CWE-22",),
        "Filename component stripping",
    ),
    SanitizerRule(
        "js-ldap-escape",
        ("ldapEscape.filter", "ldapEscape.dn", "ldap_escape.filter",
         "ldapjs.filters.escape"),
        ("CWE-90",),
        "LDAP filter metacharacter escaping",
    ),
    SanitizerRule(
        "js-encode-uri",
        ("encodeURIComponent",),
        ("CWE-601", "CWE-918"),
        "URI component encoding",
    ),
)


@dataclass(frozen=True)
class RuleSet:
    language: str
    sources: tuple[SourceRule, ...]
    sinks: tuple[SinkRule, ...]
    sanitizers: tuple[SanitizerRule, ...]

    def source_for(self, path: str) -> Optional[SourceRule]:
        for rule in self.sources:
            if match_any(rule.patterns, path):
                return rule
        return None

    def sinks_for(self, path: str) -> list[SinkRule]:
        return [r for r in self.sinks if match_any(r.patterns, path)]

    def sanitizer_for(self, path: str) -> Optional[SanitizerRule]:
        for rule in self.sanitizers:
            if match_any(rule.patterns, path):
                return rule
        return None


PYTHON_RULES = RuleSet("python", PYTHON_SOURCES, PYTHON_SINKS, PYTHON_SANITIZERS)
JS_RULES = RuleSet("javascript", JS_SOURCES, JS_SINKS, JS_SANITIZERS)
TS_RULES = RuleSet("typescript", JS_SOURCES, JS_SINKS, JS_SANITIZERS)
TSX_RULES = RuleSet("tsx", JS_SOURCES, JS_SINKS, JS_SANITIZERS)

RULESETS = {
    "python": PYTHON_RULES,
    "javascript": JS_RULES,
    "typescript": TS_RULES,
    "tsx": TSX_RULES,
}


# --------------------------------------------------------------------------
# Data-file rules
# --------------------------------------------------------------------------
#
# The hand-written catalogue above is the core; the data files in rules_data/
# extend it. The merge happens here, at import time, so that every consumer --
# the engine, `securecode rules`, the recall harness -- sees one catalogue and
# no caller has to know the split exists.
#
# The import is deliberately at the bottom of the module: rules_loader needs
# SinkRule and RECEIVER from here, and by this line both are defined.
#
# A broken data file raises rather than degrading to the built-in catalogue.
# Quietly scanning with a shorter sink list is the same failure mode as
# quietly scanning with no parser: it reports "no findings" for a reason that
# has nothing to do with the code under test.


def _without_duplicates(
    candidates: "Iterable[SinkRule]", existing: tuple["SinkRule", ...]
) -> list["SinkRule"]:
    """Strip patterns the built-in catalogue already claims.

    Imported data overlaps the hand-written rules: CodeQL's SQL models name
    ``query``, and so does ``js-sqli``. Left alone, one tainted
    ``db.query(...)`` call produces two findings for the same flow -- noise
    in a report and a broken count in anything that asserts on it.

    The built-in rule wins, because it was written against this engine's
    argument-position model and is covered by the test suite. A data rule
    left with no patterns is dropped entirely rather than kept as an empty
    shell. What was dropped is recorded in :data:`SUPPRESSED_DATA_PATTERNS`
    so the catalogue can account for it instead of losing it silently.
    """
    claimed = {pattern for rule in existing for pattern in rule.patterns}
    kept: list[SinkRule] = []
    for rule in candidates:
        patterns = tuple(p for p in rule.patterns if p not in claimed)
        dropped = [p for p in rule.patterns if p in claimed]
        if dropped:
            record = SUPPRESSED_DATA_PATTERNS.setdefault(rule.id, [])
            # typescript and tsx re-merge the JavaScript rules, so only
            # record each pattern once.
            record.extend(p for p in dropped if p not in record)
        if not patterns:
            continue
        kept.append(replace(rule, patterns=patterns))
    return kept


#: Data-file patterns dropped because a built-in rule already claims them,
#: keyed by the data rule's id. Reported by `securecode rules` rather than
#: discarded, so the catalogue can always account for every imported row.
SUPPRESSED_DATA_PATTERNS: dict[str, list[str]] = {}


def _merge_data_rules() -> dict[str, "RuleSet"]:
    from src.analysis.rules_loader import load_sinks

    loaded = load_sinks()
    merged: dict[str, RuleSet] = {}
    for language, ruleset in RULESETS.items():
        # typescript and tsx share the JavaScript catalogue, so they take the
        # JavaScript data rules too.
        key = "javascript" if language in ("typescript", "tsx") else language
        extra = tuple(_without_duplicates(loaded.get(key, ()), ruleset.sinks))
        merged[language] = RuleSet(
            language=ruleset.language,
            sources=ruleset.sources,
            sinks=ruleset.sinks + extra,
            sanitizers=ruleset.sanitizers,
        )
    return merged


RULESETS = _merge_data_rules()

PYTHON_RULES = RULESETS["python"]
JS_RULES = RULESETS["javascript"]
TS_RULES = RULESETS["typescript"]
TSX_RULES = RULESETS["tsx"]
