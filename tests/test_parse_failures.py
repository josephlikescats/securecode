"""A file that does not parse was not analysed.

Zero findings from a broken file is not a clean result -- nothing was
examined. The API already reported ``parse_ok``; the failure was that every
consumer treated the scan as a success, counted its lines towards "lines
analysed", and rendered it with the same headline as a genuinely clean file.
"""

from __future__ import annotations

import sqlite3

from fastapi.testclient import TestClient

from src.api.history import ScanHistory
from src.api.main import app, scan_history

BROKEN = (
    'from flask import request\n'
    'def get_user(:\n'
    '    uid = request.args.get("id")\n'
    '    return db.execute("SELECT * FROM u WHERE id=" + uid)\n'
)

CLEAN = (
    'def add(a, b):\n'
    '    return a + b\n'
)


def scan(client, code, path="app.py"):
    response = client.post(
        "/api/v1/scan",
        json={"code": code, "file_path": path, "language": "python"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_a_broken_file_is_not_reported_as_clean():
    scan_history.clear()
    with TestClient(app) as client:
        result = scan(client, BROKEN)

    assert result["parse_ok"] is False
    assert result["findings"] == []
    assert "SyntaxError" in (result["error"] or ""), "the reason must be named"


def test_a_clean_file_is_distinguishable_from_a_broken_one():
    """Both yield zero findings; only one of them was actually analysed."""
    scan_history.clear()
    with TestClient(app) as client:
        broken = scan(client, BROKEN, "broken.py")
        clean = scan(client, CLEAN, "clean.py")

    assert broken["findings"] == clean["findings"] == []
    assert broken["parse_ok"] is False
    assert clean["parse_ok"] is True


def test_unparsed_lines_are_not_counted_as_analysed():
    scan_history.clear()
    with TestClient(app) as client:
        scan(client, BROKEN, "broken.py")
        stats = client.get("/api/v1/stats").json()

    assert stats["lines_scanned"] == 0, (
        "lines of a file that never parsed were counted as analysed"
    )
    assert stats["scans_not_parsed"] == 1, "the skip must be reported, not hidden"
    assert stats["total_scans"] == 1, "the attempt still happened"


def test_failures_are_reported_beside_the_total_not_folded_in():
    scan_history.clear()
    with TestClient(app) as client:
        scan(client, CLEAN, "clean.py")
        scan(client, BROKEN, "broken.py")
        stats = client.get("/api/v1/stats").json()

    assert stats["total_scans"] == 2
    assert stats["scans_not_parsed"] == 1
    assert stats["lines_scanned"] == 2, "only the file that parsed contributes"


def test_the_parse_ok_column_is_added_to_an_existing_database(tmp_path):
    """A database written before the column existed must still open."""
    path = str(tmp_path / "old.db")
    connection = sqlite3.connect(path)
    connection.executescript(
        """CREATE TABLE scans (
               scan_id TEXT PRIMARY KEY, scanned_at TEXT, file_path TEXT,
               language TEXT, lines_scanned INTEGER DEFAULT 0,
               scan_time_ms REAL, has_issues INTEGER DEFAULT 0,
               finding_count INTEGER DEFAULT 0, payload TEXT NOT NULL);"""
    )
    connection.execute(
        "INSERT INTO scans (scan_id, lines_scanned, finding_count, payload) "
        "VALUES ('old-1', 42, 0, '{}')"
    )
    connection.commit()
    connection.close()

    history = ScanHistory(path=path)

    columns = {row[1] for row in sqlite3.connect(path).execute("PRAGMA table_info(scans)")}
    assert "parse_ok" in columns
    assert history.stats()["total_scans"] == 1, "the existing row survived"
    assert history.stats()["lines_scanned"] == 42, (
        "rows predating the column default to parsed, not to skipped"
    )


# --- A missing parser is not a clean scan -------------------------------
#
# Distinct from the syntax errors above. A malformed file is the scanned
# project's defect and the rest of the run is still a real scan. A missing
# parser means an entire language went unexamined, so "no findings" describes
# our installation rather than the code. This was a live bug: with
# tree-sitter absent, a directory of vulnerable JavaScript printed its parse
# errors and still exited 0, which is the one thing a gate must never do.

from src.report.model import ScanReport
from src.report.table import render as render_table


def _report_with(errors):
    report = ScanReport(root=".")
    report.files_with_errors = list(errors)
    return report


def test_a_missing_parser_is_told_apart_from_a_syntax_error():
    report = _report_with([
        ("a.js", "parser unavailable: No module named 'tree_sitter'"),
        ("b.py", "invalid syntax (line 2)"),
    ])
    assert report.unavailable_parsers() == ["a.js"]


def test_a_syntax_error_alone_does_not_void_the_gate():
    report = _report_with([("b.py", "invalid syntax (line 2)")])
    assert report.unavailable_parsers() == []


def test_the_table_will_not_print_passing_when_a_parser_is_missing():
    report = _report_with([
        ("a.js", "parser unavailable: No module named 'tree_sitter'"),
    ])
    out = render_table(report, "low")
    assert "passing" not in out
    assert "VOID" in out


def test_the_cli_exits_two_when_a_parser_is_missing(tmp_path, monkeypatch):
    from src.cli import main as cli

    js = tmp_path / "app.js"
    js.write_text(
        'const app = require("express")();\n'
        'app.get("/a", (req, res) => { res.send(eval(req.query.x)); });\n',
        encoding="utf-8",
    )

    import src.analysis.languages.js_adapter as js_adapter

    def _unavailable(*args, **kwargs):
        raise ImportError("No module named 'tree_sitter'")

    js_adapter._parser.cache_clear()
    monkeypatch.setattr(js_adapter, "_parser", _unavailable)

    code = cli.main(["scan", str(tmp_path), "--fail-on", "low"])
    assert code == 2, "a scan that could not run must not exit 0 or 1"


def test_exit_zero_does_not_suppress_a_missing_parser(tmp_path, monkeypatch):
    # --exit-zero promises to ignore what a *completed* scan found. It was
    # never a promise to ignore a scan that did not happen.
    from src.cli import main as cli
    import src.analysis.languages.js_adapter as js_adapter

    js = tmp_path / "app.js"
    js.write_text('eval(req.query.x);\n', encoding="utf-8")

    def _unavailable(*args, **kwargs):
        raise ImportError("No module named 'tree_sitter'")

    js_adapter._parser.cache_clear()
    monkeypatch.setattr(js_adapter, "_parser", _unavailable)

    code = cli.main(["scan", str(tmp_path), "--fail-on", "low", "--exit-zero"])
    assert code == 2
