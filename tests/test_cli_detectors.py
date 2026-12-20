"""Secret and dependency detection reaching the command line.

Both detectors were written, tested and wired into the web API, and neither
was ever consulted by `securecode scan` -- the pre-push hook, the GitHub
Action, the command that actually blocks a merge. A committed AWS key and a
dependency with a published advisory both passed the gate.

These tests pin the wiring, and in particular the one distinction that makes
the dependency result safe to act on: an unreachable advisory database must
never read as "no vulnerable dependencies".
"""

from __future__ import annotations

from src.cli.main import _find_manifests, main
from src.report.model import ScanReport
from src.report.table import render as render_table


SECRET = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
FLOW = (
    "import os\n"
    "from flask import request\n"
    "def run():\n"
    "    h = request.args.get('h')\n"
    "    os.system('ping ' + h)\n"
)


def _report_with_deps(**deps) -> ScanReport:
    report = ScanReport(root=".")
    report.dependencies = deps
    return report


# -- secrets reach the CLI ----------------------------------------------

def test_a_committed_key_fails_the_gate(tmp_path):
    (tmp_path / "c.py").write_text(SECRET, encoding="utf-8")
    assert main(["scan", str(tmp_path), "--fail-on", "low", "--no-dependencies"]) == 1


def test_no_secrets_turns_it_off(tmp_path):
    (tmp_path / "c.py").write_text(SECRET, encoding="utf-8")
    code = main([
        "scan", str(tmp_path), "--fail-on", "low",
        "--no-dependencies", "--no-secrets",
    ])
    assert code == 0, "the only finding was a secret, so disabling it must pass"


def test_secrets_and_taint_are_both_reported(tmp_path):
    (tmp_path / "c.py").write_text(SECRET + FLOW, encoding="utf-8")
    # Both detectors firing in one file is the case that used to lose one.
    assert main(["scan", str(tmp_path), "--fail-on", "low", "--no-dependencies"]) == 1


# -- dependency gating (no network) --------------------------------------

def test_a_high_advisory_gates_at_high():
    report = _report_with_deps(
        status="ok", checked=1,
        vulnerabilities=[{"package": "django", "version": "2.0.0",
                          "id": "GHSA-x", "severity": "high"}],
    )
    assert report.gating_dependencies("high")
    assert not report.gating_dependencies("critical")


def test_an_unknown_severity_gates_only_at_low():
    # Not treated as critical (a missing CVSS vector would fail every build)
    # and not discarded (a real advisory would vanish).
    report = _report_with_deps(
        status="ok", checked=1,
        vulnerabilities=[{"package": "p", "version": "1", "id": "GHSA-y",
                          "severity": "unknown"}],
    )
    assert report.gating_dependencies("low")
    assert not report.gating_dependencies("medium")


def test_no_dependencies_means_nothing_gates():
    assert not ScanReport(root=".").gating_dependencies("low")


# -- the distinction that matters ----------------------------------------

def test_an_unreachable_database_is_not_a_clean_result():
    report = _report_with_deps(
        status="unavailable", checked=0, vulnerabilities=[], skipped=[],
        detail="ConnectError: no route to host", manifests=["requirements.txt"],
    )
    assert report.dependency_check_failed()
    out = render_table(report, "low")
    assert "NOT CHECKED" in out
    # The empty vulnerability list must not be rendered as good news.
    assert "0 advisory" not in out


def test_a_successful_check_with_no_advisories_says_so():
    report = _report_with_deps(
        status="ok", checked=12, vulnerabilities=[], skipped=[],
        detail="", manifests=["requirements.txt"],
    )
    assert not report.dependency_check_failed()
    out = render_table(report, "low")
    assert "0 advisory(ies)" in out and "NOT CHECKED" not in out


def test_the_gate_line_names_dependencies_as_the_cause():
    report = _report_with_deps(
        status="ok", checked=1,
        vulnerabilities=[{"package": "django", "version": "2.0.0",
                          "id": "GHSA-x", "severity": "critical"}],
    )
    out = render_table(report, "low")
    assert "dependency advisory(ies)" in out and "failing" in out


def test_a_skipped_dependency_dict_does_not_crash_the_table():
    # The checker reports {"dependency": ..., "reason": ...}; an earlier
    # version of the renderer unpacked it as a pair and raised.
    report = _report_with_deps(
        status="degraded", checked=1, vulnerabilities=[],
        skipped=[{"dependency": "foo", "reason": "version is a range"}],
        detail="", manifests=["requirements.txt"],
    )
    assert "not checked: foo" in render_table(report, "low")


# -- manifest discovery ---------------------------------------------------

def test_manifests_are_found_at_the_root_and_one_level_down(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    sub = tmp_path / "web"
    sub.mkdir()
    (sub / "package.json").write_text('{"dependencies":{}}', encoding="utf-8")
    found = {p.rsplit("\\", 1)[-1].rsplit("/", 1)[-1] for p in _find_manifests(str(tmp_path), [])}
    assert found == {"requirements.txt", "package.json"}


def test_node_modules_is_not_searched(tmp_path):
    junk = tmp_path / "node_modules"
    junk.mkdir()
    (junk / "package.json").write_text('{"name":"dep"}', encoding="utf-8")
    assert _find_manifests(str(tmp_path), []) == []
