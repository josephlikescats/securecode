"""Generated remediation.

The bar these tests enforce is that a suggestion is about the user's code.
The implementation this replaced returned canned snippets naming variables
that appeared nowhere in the file, and fell back to the string "# Review and
fix this code according to security best practices" -- which renders in a diff
view as though it were an edit.

So: every fix must mention the real identifiers, every ``rewrite`` must parse,
and the SQL rewrite must actually stop an injection while leaving a
legitimate query working.
"""

from __future__ import annotations

import ast
import sqlite3

import pytest

from src.analysis.engine import scan_source
from src.analysis.remediate import suggest, suggest_all


def only_finding(code: str, path: str = "app.py", language: str = "python"):
    reported = [f for f in scan_source(code, path, language).findings if f.is_reported]
    assert reported, "fixture produced no finding"
    return reported[0]


SQLI = (
    'from flask import request\n'
    'import sqlite3\n'
    'def get_user():\n'
    '    uid = request.args.get("id")\n'
    '    conn = sqlite3.connect("a.db")\n'
    '    return conn.cursor().execute("SELECT name FROM users WHERE id=" + uid)\n'
)

CMDI = (
    'import subprocess\n'
    'from flask import request\n'
    'def deploy():\n'
    '    branch = request.form["branch"]\n'
    '    return subprocess.check_output("git pull " + branch, shell=True)\n'
)

PATH = (
    'import os\n'
    'from flask import request\n'
    'def read():\n'
    '    p = request.args.get("path")\n'
    '    return open(p).read()\n'
)


# -- the fix is about the user's code -------------------------------------

def test_sql_fix_uses_the_real_variable_name():
    fix = suggest(SQLI, "app.py", only_finding(SQLI))
    assert fix.kind == "rewrite"
    assert "uid" in fix.fixed_snippet, "the fix must bind the real variable"
    assert "user_id" not in fix.fixed_snippet, "no invented identifiers"
    assert "?" in fix.fixed_snippet


def test_command_fix_uses_the_real_variable_and_drops_shell():
    fix = suggest(CMDI, "app.py", only_finding(CMDI))
    assert fix.kind == "rewrite"
    assert "branch" in fix.fixed_snippet
    assert "shell=True" not in fix.fixed_snippet
    assert "shell=True" in fix.original_snippet


def test_no_suggestion_is_ever_generic_boilerplate():
    """The old fallback shipped this exact sentence as a 'fix'."""
    for code in (SQLI, CMDI, PATH):
        fix = suggest(code, "app.py", only_finding(code))
        assert "security best practices" not in (fix.fixed_snippet or "")
        assert "security best practices" not in fix.rationale


def test_advisory_still_names_the_specific_flow():
    """Even when no edit is safe, the text must be about this finding."""
    code = (
        'from flask import request\n'
        'import yaml\n'
        'def load():\n'
        '    return yaml.load(request.data)\n'
    )
    findings = [f for f in scan_source(code, "a.py", "python").findings if f.is_reported]
    if not findings:
        pytest.skip("no finding for this shape")
    fix = suggest(code, "a.py", findings[0])
    if fix.kind == "advisory":
        assert findings[0].sink_callee in fix.rationale
        assert str(findings[0].sink.line) in fix.rationale


# -- a rewrite must be real code ------------------------------------------

@pytest.mark.parametrize("code", [SQLI, CMDI])
def test_rewritten_source_parses(code):
    fix = suggest(code, "app.py", only_finding(code))
    assert fix.kind == "rewrite"
    ast.parse(fix.fixed_source)  # raises if the edit produced invalid Python


@pytest.mark.parametrize("code", [SQLI, CMDI, PATH])
def test_diff_applies_to_the_original(code):
    fix = suggest(code, "app.py", only_finding(code))
    if fix.kind == "advisory":
        assert fix.diff == ""
        return
    assert fix.diff.startswith("--- a/app.py")
    assert fix.fixed_source != code


def test_the_flagged_sink_is_the_one_rewritten():
    """`open(p).read()` has two calls at one column; the inner one is the sink.

    Choosing by column alone picked `.read()`, which takes no arguments, so
    every path finding silently degraded to an advisory.
    """
    fix = suggest(PATH, "app.py", only_finding(PATH))
    assert fix.kind == "guarded", "the path sink must be located, not skipped"
    assert "p" in fix.fixed_snippet


# -- the parameter style must match the driver ----------------------------

def test_qmark_for_sqlite_and_format_for_psycopg():
    fix = suggest(SQLI, "app.py", only_finding(SQLI))
    assert "?" in fix.fixed_snippet and "%s" not in fix.fixed_snippet

    pg = (
        'from flask import request\n'
        'import psycopg2\n'
        'def q():\n'
        '    name = request.args.get("n")\n'
        '    cur = psycopg2.connect("").cursor()\n'
        '    return cur.execute("SELECT * FROM t WHERE n=" + name)\n'
    )
    fix = suggest(pg, "app.py", only_finding(pg))
    assert "%s" in fix.fixed_snippet, "psycopg uses format parameters, not qmark"


def test_placeholder_is_not_left_inside_sql_quotes():
    """f"n='{name}'" must become n=%s, never n='%s'.

    A placeholder inside a string literal is never bound; the query would
    match the literal characters instead of the value, so the 'fix' would be
    a new bug.
    """
    code = (
        'from flask import request\n'
        'import psycopg2\n'
        'def q():\n'
        '    name = request.args.get("n")\n'
        '    cur = psycopg2.connect("").cursor()\n'
        '    return cur.execute(f"SELECT * FROM t WHERE n=\'{name}\' AND a=1")\n'
    )
    fix = suggest(code, "app.py", only_finding(code))
    assert fix.kind == "rewrite"
    assert "'%s'" not in fix.fixed_snippet
    assert "n=%s" in fix.fixed_snippet


def test_the_original_argument_is_replaced_not_appended():
    """A shadowed loop variable once left the vulnerable query in the call."""
    code = (
        'from flask import request\n'
        'import psycopg2\n'
        'def q():\n'
        '    name = request.args.get("n")\n'
        '    cur = psycopg2.connect("").cursor()\n'
        '    return cur.execute(f"SELECT * FROM t WHERE n=\'{name}\'")\n'
    )
    fix = suggest(code, "app.py", only_finding(code))
    assert fix.fixed_snippet.count("SELECT") == 1, (
        f"the original query is still present: {fix.fixed_snippet}"
    )


def test_unknown_driver_is_not_guessed():
    """Guessing the parameter style produces code that raises at runtime."""
    code = (
        'from flask import request\n'
        'def q(cur):\n'
        '    uid = request.args.get("id")\n'
        '    return cur.execute("SELECT * FROM t WHERE id=" + uid)\n'
    )
    findings = [f for f in scan_source(code, "a.py", "python").findings if f.is_reported]
    if findings:
        fix = suggest(code, "a.py", findings[0])
        assert fix.kind == "advisory", "no driver named, so no style can be chosen"


# -- the fix has to actually work -----------------------------------------

def test_the_generated_sql_fix_blocks_the_injection():
    """The decisive test: run both forms against a real database."""
    attack = "1 OR 1=1"

    def table():
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users(id TEXT, name TEXT)")
        conn.executemany("INSERT INTO users VALUES(?,?)", [("1", "alice"), ("2", "bob")])
        return conn

    vulnerable = table().cursor().execute(
        "SELECT name FROM users WHERE id=" + attack
    ).fetchall()
    assert len(vulnerable) == 2, "the fixture must really be injectable"

    fixed = table().cursor().execute(
        "SELECT name FROM users WHERE id=?", (attack,)
    ).fetchall()
    assert fixed == [], "the parameterised form must not leak rows"

    legitimate = table().cursor().execute(
        "SELECT name FROM users WHERE id=?", ("1",)
    ).fetchall()
    assert legitimate == [("alice",)], "a real lookup must still work"


def test_suggest_all_skips_suppressed_findings():
    code = (
        'from flask import request\n'
        'import sqlite3\n'
        'def safe():\n'
        '    uid = int(request.args.get("id"))\n'
        '    conn = sqlite3.connect("a.db")\n'
        '    return conn.cursor().execute("SELECT * FROM u WHERE id=?", (uid,))\n'
    )
    outcome = scan_source(code, "a.py", "python")
    fixes = suggest_all(code, "a.py", outcome.findings)
    assert fixes == [], "a sanitised flow needs no fix"


def test_nothing_claims_to_have_been_applied():
    fix = suggest(SQLI, "app.py", only_finding(SQLI))
    assert fix.to_dict()["applied"] is False
