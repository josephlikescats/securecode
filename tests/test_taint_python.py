"""Python taint engine: does it find real flows and decline fixed ones?

Each test states the property being checked rather than a finding count alone,
because the count is only meaningful if the source and sink are right.
"""

from __future__ import annotations

import pytest

from src.analysis.languages.python_adapter import scan_python


def reported(code: str, path: str = "t.py"):
    return [f for f in scan_python(code, path).findings if f.is_reported]


def only(code: str, path: str = "t.py"):
    findings = reported(code, path)
    assert len(findings) == 1, f"expected exactly one finding, got {len(findings)}"
    return findings[0]


# -- true positives --------------------------------------------------------

def test_fstring_sql_injection_has_distinct_source_and_sink():
    finding = only(
        "from flask import request\n"
        "def h(cur):\n"
        '    uid = request.args.get("id")\n'
        '    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    )
    assert finding.cwe == "CWE-89"
    assert finding.source.line == 3
    assert finding.sink.line == 4
    assert finding.source.line != finding.sink.line
    assert finding.flow_kinds() == ["source", "assign", "format", "sink"]
    assert finding.sink_arg_index == 0


def test_percent_format_sql_injection():
    finding = only(
        "from flask import request\n"
        "def h(cur):\n"
        '    cur.execute("SELECT * FROM t WHERE n = \'%s\'" % request.args.get("n"))\n'
    )
    assert finding.cwe == "CWE-89"
    assert "format" in finding.flow_kinds()


def test_str_concat_command_injection():
    finding = only(
        "import os\n"
        "from flask import request\n"
        "def h():\n"
        '    os.system("ping " + request.args.get("host"))\n'
    )
    assert finding.cwe == "CWE-78"
    assert finding.sink_callee == "os.system"


def test_subprocess_is_a_sink_only_with_shell_true():
    vulnerable = (
        "import subprocess\n"
        "from flask import request\n"
        "def h():\n"
        '    subprocess.run("ping " + request.args.get("h"), shell=True)\n'
    )
    safe = (
        "import subprocess\n"
        "from flask import request\n"
        "def h():\n"
        '    subprocess.run(["ping", request.args.get("h")])\n'
    )
    assert len(reported(vulnerable)) == 1
    assert reported(safe) == []


def test_shell_false_is_not_a_sink():
    code = (
        "import subprocess\n"
        "from flask import request\n"
        "def h():\n"
        '    subprocess.run("ping " + request.args.get("h"), shell=False)\n'
    )
    assert reported(code) == []


def test_route_parameters_are_sources():
    finding = only(
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        '@app.route("/u/<name>")\n'
        "def show(name):\n"
        '    return eval(name)\n'
    )
    assert finding.cwe == "CWE-95"
    assert finding.source_symbol == "name"


def test_yaml_load_without_loader_is_a_finding():
    finding = only(
        "import yaml\n"
        "from flask import request\n"
        "def h():\n"
        "    return yaml.load(request.data)\n"
    )
    assert finding.cwe == "CWE-502"


def test_loop_carried_taint_is_tracked():
    finding = only(
        "import os\n"
        "from flask import request\n"
        "def h():\n"
        '    cmd = "ls"\n'
        '    for part in request.args.get("parts"):\n'
        "        cmd = cmd + part\n"
        "    os.system(cmd)\n"
    )
    assert finding.cwe == "CWE-78"


def test_taint_through_branch_join():
    finding = only(
        "import os\n"
        "from flask import request\n"
        "def h(flag):\n"
        '    value = "safe"\n'
        "    if flag:\n"
        '        value = request.args.get("x")\n'
        "    os.system(value)\n"
    )
    assert finding.cwe == "CWE-78"


# -- fixes and sanitizers --------------------------------------------------

def test_parameterised_query_is_not_a_finding():
    code = (
        "from flask import request\n"
        "def h(cur):\n"
        '    uid = request.args.get("id")\n'
        '    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'
    )
    assert reported(code) == []


def test_numeric_cast_suppresses_rather_than_deletes():
    outcome = scan_python(
        "from flask import request\n"
        "def h(cur):\n"
        '    uid = int(request.args.get("id"))\n'
        '    cur.execute("SELECT * FROM t WHERE id = %d" % uid)\n',
        "t.py",
    )
    assert [f for f in outcome.findings if f.is_reported] == []
    suppressed = [f for f in outcome.findings if not f.is_reported]
    assert len(suppressed) == 1
    assert suppressed[0].suppressed_by == "cast-numeric"


def test_shlex_quote_sanitises_command_injection_only():
    code = (
        "import os, shlex\n"
        "from flask import request\n"
        "def h():\n"
        '    os.system("ping " + shlex.quote(request.args.get("h")))\n'
    )
    assert reported(code) == []


def test_html_escape_does_not_sanitise_sql():
    # A CWE-79 sanitizer must not silence a CWE-89 flow.
    code = (
        "import html\n"
        "from flask import request\n"
        "def h(cur):\n"
        '    cur.execute("SELECT " + html.escape(request.args.get("c")))\n'
    )
    findings = reported(code)
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-89"


# -- precision -------------------------------------------------------------

def test_sink_name_in_a_comment_is_not_a_finding():
    code = (
        "import os\n"
        "def h():\n"
        '    # os.system(request.args.get("x")) would be unsafe\n'
        "    return 1\n"
    )
    assert reported(code) == []


def test_sink_name_in_a_string_is_not_a_finding():
    code = (
        "def h():\n"
        '    doc = \'os.system("rm -rf " + request.args.get("p"))\'\n'
        "    return doc\n"
    )
    assert reported(code) == []


def test_constant_concatenation_is_not_tainted():
    code = (
        "def seed(cur):\n"
        '    name = "admin"\n'
        '    cur.execute("INSERT INTO users VALUES (\'" + name + "\')")\n'
    )
    assert reported(code) == []


def test_environment_source_has_reduced_confidence():
    finding = only(
        "import os\n"
        "def h():\n"
        '    os.system(os.environ["CMD"])\n'
    )
    assert finding.confidence < 1.0


# -- interprocedural -------------------------------------------------------

def test_interprocedural_reports_sink_in_callee_and_source_in_caller():
    finding = only(
        "import os\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "def run(target):\n"
        '    os.system("ping " + target)\n'
        '@app.route("/p")\n'
        "def p():\n"
        '    return run(request.args.get("host"))\n'
    )
    assert finding.sink.line == 5, "sink belongs in the callee"
    assert finding.source.line == 8, "source belongs at the caller"
    assert finding.sink_callee == "os.system"
    assert "arg_pass" in finding.flow_kinds()
    assert not finding.unresolved_source


def test_unresolved_parameter_is_reported_at_lower_confidence():
    finding = only(
        "def get_user(user_id):\n"
        '    return db.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
    )
    assert finding.unresolved_source is True
    assert finding.confidence == pytest.approx(0.6)
    assert finding.source_symbol == "parameter user_id"


def test_confirmed_flow_shadows_the_unresolved_report():
    findings = reported(
        "import os\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "def run(target):\n"
        "    os.system(target)\n"
        '@app.route("/p")\n'
        "def p():\n"
        '    return run(request.args.get("host"))\n'
    )
    assert len(findings) == 1
    assert not findings[0].unresolved_source


def test_taint_propagates_through_a_returning_helper():
    finding = only(
        "import os\n"
        "from flask import request\n"
        "def passthrough(value):\n"
        "    return value\n"
        "def h():\n"
        '    os.system(passthrough(request.args.get("c")))\n'
    )
    assert finding.cwe == "CWE-78"
    assert "call_return" in finding.flow_kinds()


# -- robustness ------------------------------------------------------------

def test_syntax_error_is_reported_not_swallowed():
    outcome = scan_python("def broken(:\n    pass\n", "bad.py")
    assert outcome.parse_ok is False
    assert outcome.error is not None
    assert "SyntaxError" in outcome.error
    assert outcome.findings == []


def test_empty_file_is_clean():
    outcome = scan_python("", "empty.py")
    assert outcome.parse_ok is True
    assert outcome.findings == []


def test_relocatable_coordinates_are_populated():
    finding = only(
        "from flask import request\n"
        "def h(cur):\n"
        '    cur.execute(f"SELECT {request.args.get(\'x\')}")\n'
    )
    assert finding.sink.function == "h"
    assert finding.sink.offset_in_function == 1
    assert finding.sink.function_body_hash


def test_scan_is_deterministic_across_runs():
    code = (
        "import os\n"
        "from flask import request\n"
        "def h():\n"
        '    os.system("ping " + request.args.get("h"))\n'
    )
    first = [f.stable_key() for f in reported(code)]
    second = [f.stable_key() for f in reported(code)]
    assert first == second and first
