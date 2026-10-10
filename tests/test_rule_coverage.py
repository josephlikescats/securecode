"""Vulnerability classes the catalogue was silent on.

The engine was never regex matching -- it is taint analysis over the parse
tree, which is why it suppresses a sanitised flow that a pattern would flag.
Its weakness was narrower and less obvious: a sink it does not know is a sink
it cannot reach, so six real classes produced a confident "no findings".

Each class is tested twice: once in a form that must be reported, and once in
the form a competent developer would write, which must stay silent. A rule
that cannot tell those apart is noise, not coverage.
"""

from __future__ import annotations

import pytest

from src.analysis.engine import scan_source


def reported(code: str):
    return [f for f in scan_source(code, "x.py", "python").findings if f.is_reported]


# -- classes that must now be caught --------------------------------------

VULNERABLE = {
    "ssti": (
        'import jinja2\n'
        'from flask import request\n'
        'def render():\n'
        '    return jinja2.Template(request.args.get("t")).render()\n'
    ),
    "xxe": (
        'from lxml import etree\n'
        'from flask import request\n'
        'def parse():\n'
        '    return etree.fromstring(request.data)\n'
    ),
    "ldap": (
        'import ldap\n'
        'from flask import request\n'
        'def search(conn):\n'
        '    return conn.search_s("dc=x", 2, "(uid=" + request.args.get("u") + ")")\n'
    ),
    "zip_slip": (
        'import tarfile\n'
        'from flask import request\n'
        'def upload():\n'
        '    archive = request.files["f"]\n'
        '    tarfile.open(archive).extractall("/srv")\n'
    ),
    "path_write": (
        'import shutil\n'
        'from flask import request\n'
        'def move():\n'
        '    shutil.move(request.args.get("src"), "/tmp/x")\n'
    ),
    "open_redirect": (
        'from flask import request, redirect\n'
        'def go():\n'
        '    return redirect(request.args.get("next"))\n'
    ),
}


@pytest.mark.parametrize("name", sorted(VULNERABLE))
def test_the_class_is_reported(name):
    findings = reported(VULNERABLE[name])
    assert findings, f"{name} produced no finding"
    assert findings[0].cwe, "a finding must carry a CWE"


@pytest.mark.parametrize("name", sorted(VULNERABLE))
def test_every_finding_names_a_path_to_a_sink(name):
    """A rule that fires without a flow is a pattern match wearing a costume."""
    finding = reported(VULNERABLE[name])[0]
    assert finding.flow, f"{name} reported no taint path"
    assert finding.sink_callee, "the sink must be named"


# -- the same calls, written safely, must stay silent ---------------------

SAFE = {
    "xxe_with_explicit_parser": (
        'from lxml import etree\n'
        'from flask import request\n'
        'def parse():\n'
        '    guard = etree.XMLParser(resolve_entities=False)\n'
        '    return etree.fromstring(request.data, parser=guard)\n'
    ),
    "extract_with_data_filter": (
        'import tarfile\n'
        'from flask import request\n'
        'def upload():\n'
        '    tarfile.open(request.files["f"]).extractall("/srv", filter="data")\n'
    ),
    "redirect_to_a_constant": (
        'from flask import redirect\n'
        'def go():\n'
        '    return redirect("/home")\n'
    ),
    "archive_from_a_constant_path": (
        'import tarfile\n'
        'def restore():\n'
        '    tarfile.open("/srv/backup.tar").extractall("/srv")\n'
    ),
    "template_from_a_literal": (
        'import jinja2\n'
        'def render(name):\n'
        '    return jinja2.Template("hello {{ n }}").render(n=name)\n'
    ),
    "move_between_constants": (
        'import shutil\n'
        'def archive():\n'
        '    shutil.move("/tmp/a", "/srv/a")\n'
    ),
}


@pytest.mark.parametrize("name", sorted(SAFE))
def test_the_safe_form_is_not_reported(name):
    findings = reported(SAFE[name])
    assert not findings, f"{name} was flagged: {[f.title for f in findings]}"


# -- receiver taint -------------------------------------------------------

def test_taint_in_the_receiver_is_followed():
    """`open(untrusted).extractall("/srv")` has only constant arguments.

    Matching on argument positions alone cannot see this: the dangerous value
    is the object the method is called on.
    """
    findings = reported(VULNERABLE["zip_slip"])
    assert findings, "receiver taint was not followed"
    assert findings[0].rule_id == "py-archive"


def test_the_receiver_is_not_reported_twice():
    """The receiver is evaluated once for the expression and again for the
    rule. Without memoisation the inner call reports a second time."""
    code = (
        'import tarfile\n'
        'from flask import request\n'
        'def upload():\n'
        '    tarfile.open(request.files["f"]).extractall("/srv")\n'
    )
    assert len(reported(code)) == 1


def test_an_untainted_receiver_does_not_fire():
    code = (
        'import tarfile\n'
        'from flask import request\n'
        'def upload():\n'
        '    where = request.args.get("dest")\n'
        '    tarfile.open("/srv/fixed.tar").extractall(where)\n'
    )
    # The destination is tainted, which is argument 0 -- still a real finding,
    # but it must be attributed to the argument and not to the receiver.
    findings = reported(code)
    assert findings, "a tainted destination is still path traversal"
    assert findings[0].sink_arg_index == 0
