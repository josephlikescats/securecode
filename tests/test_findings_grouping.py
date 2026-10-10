"""One open issue is one row.

Re-scanning an unchanged file used to add a full set of duplicate rows, so a
demo that scanned the same snippet three times reported fourteen findings over
four distinct defects -- and the dashboard printed all fourteen. Grouping has
to collapse those without hiding that the repetition happened.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from src.api.main import app, scan_history

VULNERABLE = (
    'from flask import request\n'
    'import sqlite3\n'
    'def get_user():\n'
    '    uid = request.args.get("id")\n'
    '    conn = sqlite3.connect("a.db")\n'
    '    return conn.cursor().execute("SELECT * FROM users WHERE id=" + uid)\n'
)


def scan(client, code=VULNERABLE, path="app.py"):
    response = client.post(
        "/api/v1/scan",
        json={"code": code, "file_path": path, "language": "python"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_rescanning_the_same_file_does_not_add_rows():
    scan_history.clear()
    with TestClient(app) as client:
        first = scan(client)
        assert first["findings"], "fixture must produce a finding"

        for _ in range(3):
            scan(client)

        body = client.get("/api/v1/findings").json()

    assert body["count"] == 1, f"three scans of one file gave {body['count']} rows"
    assert body["occurrences"] == 4, "the repetition must still be reported"
    assert body["findings"][0]["occurrences"] == 4


def test_a_different_line_is_a_different_row():
    """An edit may have changed the defect; folding them would hide that."""
    scan_history.clear()
    moved = "# a new first line\n" + VULNERABLE
    with TestClient(app) as client:
        scan(client)
        scan(client, moved)
        body = client.get("/api/v1/findings").json()

    assert body["count"] == 2, "the same defect at a new line is a new row"


def test_different_files_never_merge():
    scan_history.clear()
    with TestClient(app) as client:
        scan(client, path="one.py")
        scan(client, path="two.py")
        body = client.get("/api/v1/findings").json()

    paths = {finding["file_path"] for finding in body["findings"]}
    assert paths == {"one.py", "two.py"}
    assert body["count"] == 2


def test_grouping_can_be_turned_off():
    scan_history.clear()
    with TestClient(app) as client:
        scan(client)
        scan(client)
        raw = client.get("/api/v1/findings?group=false").json()

    assert raw["grouped"] is False
    assert raw["count"] == raw["occurrences"] == 2


def test_the_kept_row_is_the_newest():
    scan_history.clear()
    with TestClient(app) as client:
        scan(client)
        second = scan(client)
        body = client.get("/api/v1/findings").json()

    assert body["findings"][0]["scan_id"] == second["scan_id"]


def test_counts_are_never_the_page_size():
    """The dashboard label bug: a truncated list reported as a total."""
    scan_history.clear()
    with TestClient(app) as client:
        for _ in range(3):
            scan(client)
        body = client.get("/api/v1/findings?limit=1").json()

    assert body["count"] == 1
    assert body["occurrences"] == 3, "the total must survive truncation"
    assert body["truncated"] is False, "one group fits in limit=1; nothing was cut"
