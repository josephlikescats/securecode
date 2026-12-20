"""The data-file half of the sink catalogue.

The catalogue was moved partly into JSON after measuring detection recall over
39 real CVEs: whole weakness classes scored 0% not because the analysis was
too shallow -- whole-program analysis added zero findings at 1.9x the runtime
-- but because the dangerous call was never named. These tests cover the
loader, the licence provenance that makes imported rules attributable, and
the specific gaps the expansion was written to close.
"""

from __future__ import annotations

import json

import pytest

from src.analysis.engine import scan_source
from src.analysis.rules import RULESETS, SUPPRESSED_DATA_PATTERNS
from src.analysis.rules_loader import RuleDataError, _rule_from, load_sinks


# -- the loader ---------------------------------------------------------

def test_every_data_file_loads():
    loaded = load_sinks()
    assert loaded, "no data rules loaded at all"
    assert "python" in loaded and "javascript" in loaded


def test_a_missing_field_is_an_error_not_a_skip():
    # A skipped rule is a silently shorter catalogue, which reports "no
    # findings" for a reason unrelated to the code being scanned.
    with pytest.raises(RuleDataError, match="missing"):
        _rule_from({"id": "x", "patterns": ["a"]}, "test")


def test_an_unknown_severity_is_rejected():
    raw = {
        "id": "x", "patterns": ["a"], "arg_indices": [0], "cwe": "CWE-1",
        "category": "c", "severity": "catastrophic", "title": "t",
        "invariant": "i",
    }
    with pytest.raises(RuleDataError, match="severity"):
        _rule_from(raw, "test")


def test_a_rule_with_no_patterns_is_rejected():
    raw = {
        "id": "x", "patterns": [], "arg_indices": [0], "cwe": "CWE-1",
        "category": "c", "severity": "high", "title": "t", "invariant": "i",
    }
    with pytest.raises(RuleDataError, match="no patterns"):
        _rule_from(raw, "test")


def test_a_broken_data_file_raises(tmp_path, monkeypatch):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    import src.analysis.rules_loader as loader
    monkeypatch.setattr(loader, "DATA_DIR", str(tmp_path))
    with pytest.raises(RuleDataError, match="not valid JSON"):
        load_sinks(["bad.json"])


# -- provenance and attribution -----------------------------------------

def test_every_sink_rule_declares_a_provenance():
    for language, ruleset in RULESETS.items():
        for rule in ruleset.sinks:
            assert rule.provenance, f"{language}:{rule.id} has no provenance"


def test_imported_rules_are_attributable_as_a_group():
    # The NOTICE file credits CodeQL for exactly these. If provenance stopped
    # being carried, the licence notice would silently become wrong.
    imported = [
        rule
        for ruleset in RULESETS.values()
        for rule in ruleset.sinks
        if rule.provenance == "codeql-mad"
    ]
    assert imported, "no CodeQL-derived rules found, but NOTICE credits them"


def test_the_notice_file_credits_codeql():
    with open("NOTICE", "r", encoding="utf-8") as handle:
        notice = handle.read()
    assert "github/codeql" in notice
    assert "MIT" in notice
    # Semgrep's licence forbids redistribution; nothing from it may appear.
    assert "semgrep-rules" in notice and "NOT used" in notice


def test_no_semgrep_content_is_vendored():
    with open("src/analysis/rules_data/authored_sinks.json", "r", encoding="utf-8") as handle:
        data = json.load(handle)
    for rules in data["sinks_by_language"].values():
        for rule in rules:
            assert rule["provenance"] == "authored"


# -- duplicate suppression ----------------------------------------------

def test_a_data_rule_does_not_double_report_a_builtin_sink():
    # *.query is claimed by js-sqli and by CodeQL's SQL model. One tainted
    # call must produce one finding, not two.
    assert "*.query" in SUPPRESSED_DATA_PATTERNS.get("mad-sql-injection", [])


def test_no_pattern_is_claimed_by_two_rules_in_one_language():
    for language, ruleset in RULESETS.items():
        seen: dict[str, str] = {}
        for rule in ruleset.sinks:
            for pattern in rule.patterns:
                assert pattern not in seen, (
                    f"{language}: {pattern} claimed by {seen.get(pattern)} "
                    f"and {rule.id}"
                )
                seen[pattern] = rule.id


# -- the gaps the expansion was written to close -------------------------

def _findings(source: str, path: str):
    outcome = scan_source(source, path)
    assert outcome.parse_ok, outcome.error
    return outcome.findings


def test_jquery_html_is_an_xss_sink():
    # Measured at 0 of 3 before this rule existed; CWE-79 was the largest
    # class in the corpus and scored 7.1%.
    source = (
        'const u = new URLSearchParams(location.search).get("u");\n'
        '$("#out").html("<b>" + u + "</b>");\n'
    )
    found = _findings(source, "a.js")
    assert any(f.cwe == "CWE-79" for f in found), found


def test_the_dom_append_text_path_is_not_a_finding():
    # The reason *.append was deliberately rejected: Element.append(string)
    # inserts a text node and is safe. A rule that fired here would trade the
    # zero-false-positive property for recall.
    source = (
        'const u = new URLSearchParams(location.search).get("u");\n'
        'document.getElementById("out").append(u);\n'
    )
    assert not _findings(source, "a.js")


def test_django_mark_safe_is_an_xss_sink():
    source = (
        "from django.utils.safestring import mark_safe\n"
        "def view(request):\n"
        "    name = request.GET.get('name')\n"
        "    return mark_safe('<b>' + name + '</b>')\n"
    )
    found = _findings(source, "v.py")
    assert any(f.cwe == "CWE-79" for f in found), found


def test_sqlalchemy_exec_driver_sql_is_a_sql_sink():
    source = (
        "from flask import request\n"
        "def view(conn):\n"
        "    uid = request.args.get('id')\n"
        "    return conn.exec_driver_sql('SELECT * FROM t WHERE id=' + uid)\n"
    )
    found = _findings(source, "v.py")
    assert any(f.cwe == "CWE-89" for f in found), found


def test_yaml_unsafe_load_is_a_deserialization_sink():
    source = (
        "import yaml\n"
        "from flask import request\n"
        "def view():\n"
        "    return yaml.unsafe_load(request.data)\n"
    )
    found = _findings(source, "v.py")
    assert any(f.cwe == "CWE-502" for f in found), found


def test_nosql_injection_is_a_covered_class():
    # CWE-943 had no rule at all before the CodeQL import.
    covered = {
        rule.cwe for ruleset in RULESETS.values() for rule in ruleset.sinks
    }
    assert "CWE-943" in covered
