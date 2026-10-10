"""The coverage probe's classes, in their JavaScript forms.

The Python catalogue gained six classes when a probe showed the engine was
sound on what it modelled and silent on what it did not. The JavaScript
catalogue had the same hole and is the half of the product that scans the
dashboard's own stack, so the classes are mirrored here.

Mirrored is not copied: a JavaScript sink takes its options in an object
rather than in keyword arguments, and two of these classes carry their taint
in the receiver, so the adapter had to learn both before the rules could say
anything. Each class is tested twice -- once in a form that must be reported,
once in the form a competent developer would write, which must stay silent.

Two Python classes are deliberately **not** mirrored, and are asserted as
gaps at the bottom of this file rather than left to be rediscovered:
unsafe YAML load (safe or not depending on a dependency version invisible at
the call site) and NoSQL injection (its sink is indistinguishable from
``Array.prototype.find``).
"""

from __future__ import annotations

import pytest

from src.analysis.languages.js_adapter import scan_js


def reported(code: str, path: str = "t.js"):
    return [f for f in scan_js(code, path, "javascript").findings if f.is_reported]


# -- classes that must now be caught --------------------------------------

VULNERABLE = {
    "ssti": (
        'const ejs = require("ejs");\n'
        'app.get("/p", (req, res) => {\n'
        "  res.send(ejs.render(req.query.tpl));\n"
        "});\n"
    ),
    "xxe": (
        'const libxmljs = require("libxmljs");\n'
        'app.post("/x", (req, res) => {\n'
        "  const doc = libxmljs.parseXml(req.body.xml, { noent: true });\n"
        "  res.send(doc.toString());\n"
        "});\n"
    ),
    "ldap": (
        'app.get("/u", (req, res) => {\n'
        '  client.search("dc=example", { filter: "(uid=" + req.query.u + ")" });\n'
        "});\n"
    ),
    "zip_slip": (
        'const AdmZip = require("adm-zip");\n'
        'app.post("/up", (req, res) => {\n'
        "  new AdmZip(req.body.archive).extractAllTo(\"/srv\", true);\n"
        "});\n"
    ),
    "path_write": (
        'const fs = require("fs");\n'
        'app.post("/save", (req, res) => {\n'
        "  fs.writeFileSync(req.body.name, \"data\");\n"
        "});\n"
    ),
    "path_write_promises": (
        'const fsp = require("fs").promises;\n'
        'app.post("/save", async (req, res) => {\n'
        "  await fsp.appendFile(req.body.name, \"data\");\n"
        "});\n"
    ),
    "open_redirect": (
        'app.get("/go", (req, res) => {\n'
        "  res.redirect(req.query.next);\n"
        "});\n"
    ),
    "deserialize": (
        'const serialize = require("node-serialize");\n'
        'app.post("/s", (req, res) => {\n'
        "  serialize.unserialize(req.body.payload);\n"
        "});\n"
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


@pytest.mark.parametrize("name", sorted(VULNERABLE))
def test_one_call_reports_once(name):
    """Two rules matching one call, or a receiver evaluated twice, both show
    up here before they show up in a user's findings list."""
    assert len(reported(VULNERABLE[name])) == 1


# -- the same calls, written safely, must stay silent ---------------------

SAFE = {
    "template_from_a_literal": (
        'const ejs = require("ejs");\n'
        'app.get("/p", (req, res) => {\n'
        '  res.send(ejs.render("<p><%= name %></p>", { name: req.query.n }));\n'
        "});\n"
    ),
    "xml_without_entity_expansion": (
        'const libxmljs = require("libxmljs");\n'
        'app.post("/x", (req, res) => {\n'
        "  libxmljs.parseXml(req.body.xml);\n"
        "});\n"
    ),
    "xml_with_entities_turned_off": (
        'const libxmljs = require("libxmljs");\n'
        'app.post("/x", (req, res) => {\n'
        "  libxmljs.parseXml(req.body.xml, { noent: false });\n"
        "});\n"
    ),
    "ldap_filter_is_escaped": (
        'const ldapEscape = require("ldap-escape");\n'
        'app.get("/u", (req, res) => {\n'
        '  const u = ldapEscape.filter(req.query.u);\n'
        '  client.search("dc=example", { filter: "(uid=" + u + ")" });\n'
        "});\n"
    ),
    "ldap_filter_is_constant": (
        'app.get("/u", (req, res) => {\n'
        '  client.search("dc=example", { filter: "(objectClass=*)" });\n'
        "});\n"
    ),
    "string_search_is_not_an_ldap_query": (
        'app.get("/u", (req, res) => {\n'
        '  const hit = "a long haystack".search(req.query.needle);\n'
        "  res.send(String(hit));\n"
        "});\n"
    ),
    "extract_with_a_filter": (
        'const tar = require("tar");\n'
        'app.post("/up", (req, res) => {\n'
        "  tar.x({ file: req.body.archive, cwd: \"/srv\", filter: safeEntry });\n"
        "});\n"
    ),
    "archive_from_a_constant_path": (
        'const tar = require("tar");\n'
        'function restore() {\n'
        '  tar.x({ file: "/srv/backup.tar", cwd: "/srv" });\n'
        "}\n"
    ),
    "write_to_a_sanitised_filename": (
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const BASE = "/srv/uploads";\n'
        'app.post("/save", (req, res) => {\n'
        '  fs.writeFileSync(path.join(BASE, path.basename(req.body.name)), "x");\n'
        "});\n"
    ),
    "redirect_to_a_constant": (
        'app.get("/go", (req, res) => {\n'
        '  res.redirect("/home");\n'
        "});\n"
    ),
    "json_parse_is_not_deserialization": (
        'app.post("/s", (req, res) => {\n'
        "  const data = JSON.parse(req.body.payload);\n"
        "  res.json(data);\n"
        "});\n"
    ),
}


@pytest.mark.parametrize("name", sorted(SAFE))
def test_the_safe_form_is_not_reported(name):
    findings = reported(SAFE[name])
    assert not findings, f"{name} was flagged: {[f.title for f in findings]}"


# -- receiver taint -------------------------------------------------------

def test_taint_in_the_receiver_is_followed():
    """`new AdmZip(untrusted).extractAllTo("/srv")` has constant arguments.

    Matching on argument positions alone cannot see this: the dangerous value
    is the object the method is called on. Until this change the JavaScript
    adapter evaluated the receiver only after the sink rules had run, so no
    rule could ask about it.
    """
    finding = reported(VULNERABLE["zip_slip"])[0]
    assert finding.rule_id == "js-archive"
    assert finding.sink_arg_index == -1


def test_a_receiver_finding_does_not_read_as_argument_minus_one():
    """-1 is an internal sentinel. A developer reads the flow, not the enum."""
    finding = reported(VULNERABLE["zip_slip"])[0]
    assert "the receiver" in finding.flow[-1].detail
    assert "-1" not in finding.flow[-1].detail


def test_an_untainted_receiver_does_not_fire():
    code = (
        'const AdmZip = require("adm-zip");\n'
        'app.post("/up", (req, res) => {\n'
        '  new AdmZip("/srv/fixed.zip").extractAllTo(req.body.dest, true);\n'
        "});\n"
    )
    # The destination is tainted, which is argument 0 -- still a real finding,
    # but it must be attributed to the argument and not to the receiver.
    findings = reported(code)
    assert findings, "a tainted destination is still path traversal"
    assert findings[0].sink_arg_index == 0


# -- options objects, this language's keyword arguments -------------------

def test_an_option_that_opts_into_danger_is_what_makes_the_sink():
    """libxmljs does not expand entities unless asked. The rule fires on the
    call that asks, not on every parse of untrusted XML."""
    assert reported(VULNERABLE["xxe"]), "noent: true was not treated as a sink"
    assert not reported(SAFE["xml_without_entity_expansion"])


def test_a_shorthand_option_counts_as_present():
    """`{ filter }` and `{ filter: filter }` are the same call."""
    code = (
        'const tar = require("tar");\n'
        'app.post("/up", (req, res) => {\n'
        "  const filter = safeEntry;\n"
        "  tar.x({ file: req.body.archive, filter });\n"
        "});\n"
    )
    assert not reported(code), "a shorthand property was not read as an option"


# -- gaps asserted rather than left silent --------------------------------

def test_yaml_load_is_a_known_gap():
    """js-yaml `load` executes custom types in v3 and is safe in v4. The call
    site does not say which is installed, so the engine does not guess.

    This test records the decision. If a rule is added, it fails and the
    reason has to be revisited rather than quietly overwritten.
    """
    code = (
        'const yaml = require("js-yaml");\n'
        'app.post("/y", (req, res) => {\n'
        "  yaml.load(req.body.doc);\n"
        "});\n"
    )
    assert not reported(code)


def test_nosql_injection_is_a_known_gap():
    """`collection.find(filter)` and `array.find(predicate)` are the same
    access path. A rule on `*.find` would fire on ordinary array code; the
    engine has no type information to separate them.
    """
    code = (
        'app.get("/u", (req, res) => {\n'
        "  db.collection(\"users\").find({ $where: req.query.q });\n"
        "});\n"
    )
    assert not reported(code)


def test_ldap_needs_a_filter_key_not_just_a_second_argument():
    """This rule fired 15 times on the study corpus and found no LDAP.

    Every hit was jQuery UI's `this.search(value, event)`. `*.search` with a
    tainted argument 1 is not enough evidence of a directory query; the
    options object has to carry a filter. Keep this test: without it the
    rule reverts to flagging ordinary UI code as an injection.
    """
    jquery_ui_shape = (
        "$.widget(\"ui.autocomplete\", {\n"
        "  _searchTimeout: function(event) {\n"
        "    this.search(null, event);\n"
        "  },\n"
        "});\n"
    )
    assert not reported(jquery_ui_shape)


def test_an_options_object_built_elsewhere_is_a_known_miss():
    """Stated, not hidden: the engine reads options written at the call site.

    A filter assembled into a variable first is not matched. This is the
    cost of the fix above, and it is a miss rather than a false positive.
    """
    code = (
        'app.get("/u", (req, res) => {\n'
        '  const opts = { filter: "(uid=" + req.query.u + ")" };\n'
        '  client.search("dc=example", opts);\n'
        "});\n"
    )
    assert not reported(code)


def test_an_assignment_cannot_satisfy_a_call_shaped_rule():
    """`url.search = value` is not an LDAP query.

    The assignment path reported index 0 for whichever rule matched the
    target's access path, ignoring both the rule's argument positions and its
    required options. js-ldap asks about argument 1 of a call carrying a
    filter option; an assignment has neither. This was eight more false
    positives on the study corpus, found only because the corpus was scanned.
    """
    code = (
        "self.addEventListener('fetch', (event) => {\n"
        "  const paramValue = new URL(event.request.url).searchParams.get('q');\n"
        "  const url = new URL(event.request.url);\n"
        "  url.search = paramValue;\n"
        "});\n"
    )
    assert not [f for f in reported(code) if f.rule_id == "js-ldap"]


def test_the_assignment_path_still_catches_dom_xss():
    """The case the assignment path exists for must keep working."""
    code = (
        'app.get("/x", (req, res) => {\n'
        "  document.getElementById('o').innerHTML = req.query.html;\n"
        "});\n"
    )
    findings = reported(code)
    assert findings and findings[0].rule_id == "js-xss-dom"
    assert findings[0].sink_arg_index == 0
