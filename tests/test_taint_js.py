"""JavaScript/TypeScript taint engine, over tree-sitter.

Includes the cases that defeat brace-matching scope resolution, since that is
what tree-sitter was adopted to fix.
"""

from __future__ import annotations

import pytest

from src.analysis.languages.js_adapter import scan_js


def reported(code: str, path: str = "t.js", language: str = "javascript"):
    return [f for f in scan_js(code, path, language).findings if f.is_reported]


def only(code: str, path: str = "t.js", language: str = "javascript"):
    findings = reported(code, path, language)
    assert len(findings) == 1, f"expected exactly one finding, got {len(findings)}"
    return findings[0]


# -- true positives --------------------------------------------------------

def test_template_literal_sql_injection():
    finding = only(
        'app.get("/u", (req, res) => {\n'
        "  const id = req.query.id;\n"
        "  db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "});\n"
    )
    assert finding.cwe == "CWE-89"
    assert finding.source.line == 2
    assert finding.sink.line == 3
    assert finding.flow_kinds() == ["source", "assign", "format", "sink"]


def test_concat_command_injection():
    finding = only(
        'const cp = require("child_process");\n'
        'app.get("/p", (req, res) => {\n'
        '  cp.exec("ping " + req.query.host);\n'
        "});\n"
    )
    assert finding.cwe == "CWE-78"


def test_innerhtml_assignment_is_a_sink_without_a_call():
    finding = only(
        "function render() {\n"
        "  const name = location.search;\n"
        '  document.getElementById("o").innerHTML = "<b>" + name + "</b>";\n'
        "}\n"
    )
    assert finding.cwe == "CWE-79"
    assert finding.sink.line == 3


def test_concise_arrow_body_is_analysed():
    finding = only('app.get("/f", (req, res) => fs.readFileSync(req.query.path));\n')
    assert finding.cwe == "CWE-22"


def test_open_redirect():
    finding = only(
        'app.get("/r", (req, res) => {\n'
        "  res.redirect(req.query.next);\n"
        "});\n"
    )
    assert finding.cwe == "CWE-601"


def test_typescript_is_supported():
    finding = only(
        "function handler(req: Request, res: Response): void {\n"
        "  const id: string = req.query.id as string;\n"
        "  db.query(`SELECT ${id}`);\n"
        "}\n",
        "t.ts",
        "typescript",
    )
    assert finding.cwe == "CWE-89"


def test_tsx_is_supported():
    outcome = scan_js(
        "export const C = () => {\n"
        "  const q = location.hash;\n"
        "  return <div dangerouslySetInnerHTML={{ __html: q }} />;\n"
        "};\n",
        "C.tsx",
        "tsx",
    )
    assert outcome.parse_ok is True


# -- fixes and sanitizers --------------------------------------------------

def test_placeholder_query_is_not_a_finding():
    code = (
        'app.get("/u", (req, res) => {\n'
        "  const id = req.query.id;\n"
        '  db.query("SELECT * FROM users WHERE id = ?", [id]);\n'
        "});\n"
    )
    assert reported(code) == []


def test_parseint_suppresses_rather_than_deletes():
    outcome = scan_js(
        'app.get("/u", (req, res) => {\n'
        "  const id = parseInt(req.query.id);\n"
        "  db.query(`SELECT ${id}`);\n"
        "});\n",
        "t.js",
    )
    assert [f for f in outcome.findings if f.is_reported] == []
    suppressed = [f for f in outcome.findings if not f.is_reported]
    assert suppressed and suppressed[0].suppressed_by == "cast-numeric"


def test_escape_html_sanitises_xss():
    code = (
        "function render() {\n"
        "  el.innerHTML = escapeHtml(location.search);\n"
        "}\n"
    )
    assert reported(code) == []


def test_path_basename_does_not_sanitise_sql():
    code = (
        'app.get("/u", (req, res) => {\n'
        "  db.query(`SELECT ${path.basename(req.query.id)}`);\n"
        "});\n"
    )
    findings = reported(code)
    assert len(findings) == 1 and findings[0].cwe == "CWE-89"


# -- precision -------------------------------------------------------------

def test_sink_in_a_line_comment_is_not_a_finding():
    code = (
        "function f() {\n"
        '  // cp.exec("rm -rf " + req.query.x);\n'
        "  return 1;\n"
        "}\n"
    )
    assert reported(code) == []


def test_sink_in_a_block_comment_is_not_a_finding():
    code = "function f() {\n  /* db.query(`SELECT ${req.query.x}`); */\n  return 1;\n}\n"
    assert reported(code) == []


def test_sink_inside_a_string_is_not_a_finding():
    code = 'function f() {\n  return "db.query(`SELECT ${req.query.x}`)";\n}\n'
    assert reported(code) == []


def test_brace_inside_a_string_does_not_break_scope_resolution():
    # Brace matching would end `outer` at the brace inside the string literal
    # and attribute the sink to the wrong function, or miss it entirely.
    finding = only(
        "function outer(req) {\n"
        '  const decoy = "function fake() { return 1; }";\n'
        "  const p = req.query.file;\n"
        "  fs.readFileSync(p);\n"
        "}\n"
    )
    assert finding.sink.function == "outer"
    assert finding.sink.line == 4


def test_regex_literal_with_braces_does_not_break_scope():
    finding = only(
        "function outer(req) {\n"
        "  const re = /^\\{[a-z]{2,8}\\}$/;\n"
        "  fs.readFileSync(req.query.file);\n"
        "}\n"
    )
    assert finding.sink.function == "outer"


def test_nested_closure_resolves_to_the_inner_function():
    finding = only(
        "function outer() {\n"
        "  return function inner(req) {\n"
        "    fs.readFileSync(req.query.p);\n"
        "  };\n"
        "}\n"
    )
    assert finding.sink.function.endswith("inner")


# -- interprocedural -------------------------------------------------------

def test_interprocedural_reports_sink_in_callee():
    finding = only(
        'const cp = require("child_process");\n'
        "function doPing(target) {\n"
        '  cp.exec("ping " + target);\n'
        "}\n"
        'app.get("/p", (req, res) => {\n'
        "  doPing(req.query.host);\n"
        "});\n"
    )
    assert finding.sink.line == 3
    assert finding.source.line == 6
    assert not finding.unresolved_source


def test_unresolved_parameter_lowers_confidence():
    finding = only("function run(cmd) {\n  cp.exec(cmd);\n}\n")
    assert finding.unresolved_source is True
    assert finding.confidence == pytest.approx(0.6, abs=0.01)


# -- robustness ------------------------------------------------------------

def test_broken_syntax_is_flagged_but_recovers():
    outcome = scan_js("function f( {\n  return;\n", "bad.js")
    assert outcome.parse_ok is False
    assert outcome.error is not None


def test_empty_file_is_clean():
    outcome = scan_js("", "empty.js")
    assert outcome.findings == []


def test_relocatable_coordinates_are_populated():
    finding = only(
        "function outer(req) {\n"
        "  fs.readFileSync(req.query.file);\n"
        "}\n"
    )
    assert finding.sink.function == "outer"
    assert finding.sink.offset_in_function == 1
    assert finding.sink.function_body_hash


class TestReactJsxSink:
    """``dangerouslySetInnerHTML`` -- React's main XSS sink.

    A JSX attribute is neither a call nor an assignment, so it needs its own
    case in the adapter. This project ships a React app, so the gap mattered.
    """

    def test_tainted_html_reaches_the_jsx_sink(self):
        source = (
            "function render() {\n"
            "  const raw = window.location.hash;\n"
            "  return <div dangerouslySetInnerHTML={{__html: raw}} />;\n"
            "}\n"
        )
        outcome = scan_js(source, "C.tsx", "tsx")
        assert outcome.parse_ok
        reported = [f for f in outcome.findings if f.is_reported]
        assert len(reported) == 1
        finding = reported[0]
        assert finding.rule_id == "js-xss-react"
        assert finding.cwe == "CWE-79"
        assert finding.sink_callee == "dangerouslySetInnerHTML"

    def test_sanitised_html_is_suppressed_not_dropped(self):
        source = (
            'import DOMPurify from "dompurify";\n'
            "function render() {\n"
            "  const raw = window.location.hash;\n"
            "  return <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(raw)}} />;\n"
            "}\n"
        )
        outcome = scan_js(source, "C.tsx", "tsx")
        assert outcome.findings, "sanitised flow must be retained, not deleted"
        assert all(not f.is_reported for f in outcome.findings)
        assert outcome.findings[0].suppressed_by

    def test_constant_html_is_not_a_finding(self):
        source = (
            "function render() {\n"
            '  return <div dangerouslySetInnerHTML={{__html: "<b>hi</b>"}} />;\n'
            "}\n"
        )
        outcome = scan_js(source, "C.tsx", "tsx")
        assert [f for f in outcome.findings if f.is_reported] == []

    def test_other_jsx_attributes_are_not_sinks(self):
        source = (
            "function render() {\n"
            "  const raw = window.location.hash;\n"
            "  return <div title={raw} />;\n"
            "}\n"
        )
        outcome = scan_js(source, "C.tsx", "tsx")
        assert [f for f in outcome.findings if f.is_reported] == []

    def test_unresolved_parameter_is_reported_and_marked(self):
        source = (
            "export function C(body) {\n"
            "  return <div dangerouslySetInnerHTML={{__html: body}} />;\n"
            "}\n"
        )
        outcome = scan_js(source, "C.tsx", "tsx")
        reported = [f for f in outcome.findings if f.is_reported]
        assert len(reported) == 1
        assert reported[0].unresolved_source is True

    def test_destructured_props_are_a_known_miss(self):
        """Documents an adapter-wide limitation, not a JSX-specific one.

        Destructured parameters are not tracked as parameters, so the flow is
        invisible here exactly as it is for ``innerHTML``. React props are
        usually destructured, so this materially limits the new sink's reach
        in real code. Asserted so that fixing destructuring flips this test
        rather than passing silently.
        """
        jsx = (
            "export function C({ body }) {\n"
            "  return <div dangerouslySetInnerHTML={{__html: body}} />;\n"
            "}\n"
        )
        dom = (
            "export function C({ body }) {\n"
            '  document.getElementById("x").innerHTML = body;\n'
            "}\n"
        )
        assert [f for f in scan_js(jsx, "C.tsx", "tsx").findings if f.is_reported] == []
        assert [f for f in scan_js(dom, "C.tsx", "tsx").findings if f.is_reported] == []


class TestHandlerNamesAreLineIndependent:
    """``stable_key`` must survive a line shift.

    The enclosing-function name used to embed the handler's line number
    ("router.get#handler@191"), and ``TaintFinding.stable_key`` is built from
    that name. So the harness lost the finding after any edit above it and
    recorded a spurious LOST -- a harness defect that reads as a detector
    limitation, which is exactly what the study must not do. Found on the real
    corpus: 35 such cells.
    """

    ROUTES = (
        "import express from 'express';\n"
        "const router = express.Router();\n"
        "router.get('/diff', async (req, res) => {\n"
        "  const p = req.query.path;\n"
        "  fs.readFile(p);\n"
        "});\n"
        "router.post('/discard', async (req, res) => {\n"
        "  const q = req.body.path;\n"
        "  fs.unlink(q);\n"
        "});\n"
    )

    def test_inserting_lines_above_does_not_change_stable_key(self):
        before = scan_js(self.ROUTES, "routes.js", "javascript")
        shifted = scan_js(
            "// banner\n// banner\n// banner\n" + self.ROUTES,
            "routes.js",
            "javascript",
        )
        assert before.findings and shifted.findings
        assert {f.stable_key() for f in before.findings} == {
            f.stable_key() for f in shifted.findings
        }

    def test_handler_name_carries_the_route_not_a_line(self):
        outcome = scan_js(self.ROUTES, "routes.js", "javascript")
        names = {f.sink.function for f in outcome.findings}
        assert "router.get#handler:/diff#0" in names
        assert "router.post#handler:/discard#0" in names
        for name in names:
            assert "@" not in (name or ""), f"line number leaked into {name}"

    def test_distinct_routes_keep_distinct_keys(self):
        outcome = scan_js(self.ROUTES, "routes.js", "javascript")
        keys = [f.stable_key() for f in outcome.findings]
        assert len(keys) == len(set(keys)) == 2

    def test_same_route_registered_twice_is_not_collapsed(self):
        source = (
            "router.get('/x', async (req, res) => {\n"
            "  fs.readFile(req.query.a);\n"
            "});\n"
            "router.get('/x', async (req, res) => {\n"
            "  fs.unlink(req.query.b);\n"
            "});\n"
        )
        outcome = scan_js(source, "routes.js", "javascript")
        names = {f.sink.function for f in outcome.findings}
        assert len(names) == 2, f"handlers collapsed into one name: {names}"
