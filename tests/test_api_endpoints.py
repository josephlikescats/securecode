"""End-to-end API behaviour, driven through the real FastAPI app.

No mocking of the analysis layer: these tests fail if the detector, the
serializer, the fingerprint generator or the scan store regress.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from src.api.main import app, scan_history

VULNERABLE_PY = (
    "from flask import Flask, request\n"
    "import sqlite3\n"
    "app = Flask(__name__)\n"
    '@app.route("/user")\n'
    "def get_user():\n"
    '    uid = request.args.get("id")\n'
    '    cur = sqlite3.connect("app.db").cursor()\n'
    '    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    "    return cur.fetchall()\n"
)

FIXED_PY = (
    "from flask import Flask, request\n"
    "import sqlite3\n"
    "app = Flask(__name__)\n"
    '@app.route("/user")\n'
    "def get_user():\n"
    '    uid = request.args.get("id")\n'
    '    cur = sqlite3.connect("app.db").cursor()\n'
    '    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'
    "    return cur.fetchall()\n"
)


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def clear_history(tmp_path_factory):
    """Isolate each test from the durable history, and from each other.

    History is SQLite-backed now, so a test that does not redirect it would
    read and write the developer's real dashboard data. The path is pointed at
    a temporary file for the whole session and the table is emptied around
    every test.
    """
    database = tmp_path_factory.mktemp("history") / "scan_history.db"
    scan_history._path = str(database)
    scan_history._init_schema()
    scan_history.clear()
    yield
    scan_history.clear()


def scan(client, code: str, language: str = "python", path: str = "app.py"):
    response = client.post(
        "/api/v1/scan",
        json={"code": code, "language": language, "file_path": path},
    )
    assert response.status_code == 200, response.text
    return response.json()


# -- health ----------------------------------------------------------------

def test_health_reports_the_analysis_engine(client):
    body = client.get("/health").json()
    assert body["status"] == "healthy"
    assert body["engine"] == "taint-ast"
    assert body["ml_enabled"] is False
    assert "python" in body["languages"]
    assert "javascript" in body["languages"]


def test_root_is_reachable(client):
    assert client.get("/").status_code == 200


# -- scanning --------------------------------------------------------------

def test_scan_returns_a_finding_with_a_real_flow(client):
    body = scan(client, VULNERABLE_PY)
    assert body["has_issues"] is True
    assert body["parse_ok"] is True
    assert body["functions_analyzed"] >= 1

    findings = body["findings"]
    assert len(findings) == 1
    finding = findings[0]

    assert finding["cwe_id"] == "CWE-89"
    assert finding["severity"] == "critical"
    assert finding["source_line"] == 6
    assert finding["sink_line"] == 8
    assert finding["source_line"] != finding["sink_line"]
    assert finding["sink_callee"].endswith("execute")
    assert [step["kind"] for step in finding["flow"]] == [
        "source", "assign", "format", "sink",
    ]
    assert finding["function_name"] == "get_user"
    assert finding["function_body_hash"]
    assert finding["remediation"]
    assert finding["references"]


def test_scan_of_fixed_code_reports_nothing(client):
    body = scan(client, FIXED_PY)
    assert body["has_issues"] is False
    assert body["findings"] == []


def test_scan_emits_one_fingerprint_per_finding(client):
    body = scan(client, VULNERABLE_PY)
    assert len(body["fingerprints"]) == len(body["findings"]) == 1
    fingerprint = body["fingerprints"][0]
    assert fingerprint["fingerprint_id"].startswith("af_")
    assert fingerprint["security_invariant"]
    assert fingerprint["malicious_inputs"]
    assert fingerprint["benign_inputs"]


def test_repeated_scans_produce_the_same_fingerprint(client):
    first = scan(client, VULNERABLE_PY)["fingerprints"][0]["fingerprint_id"]
    second = scan(client, VULNERABLE_PY)["fingerprints"][0]["fingerprint_id"]
    assert first == second


def test_javascript_scan_works(client):
    body = scan(
        client,
        'app.get("/u", (req, res) => {\n'
        "  const id = req.query.id;\n"
        "  db.query(`SELECT * FROM t WHERE id = ${id}`);\n"
        "});\n",
        language="javascript",
        path="server.js",
    )
    assert len(body["findings"]) == 1
    assert body["findings"][0]["cwe_id"] == "CWE-89"


def test_hardcoded_secret_is_reported(client):
    body = scan(client, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    assert len(body["findings"]) == 1
    assert body["findings"][0]["cwe_id"] == "CWE-798"
    assert body["findings"][0]["source"] == "literal"


def test_syntax_error_is_surfaced_not_a_500(client):
    body = scan(client, "def broken(:\n    pass\n")
    assert body["parse_ok"] is False
    assert body["error"] is not None
    assert body["findings"] == []


def test_empty_code_is_rejected_or_clean(client):
    response = client.post(
        "/api/v1/scan", json={"code": "", "language": "python"}
    )
    assert response.status_code in (200, 422)
    if response.status_code == 200:
        assert response.json()["findings"] == []


def test_suppressed_flows_are_counted_separately(client):
    body = scan(
        client,
        "from flask import request\n"
        "def h(cur):\n"
        '    uid = int(request.args.get("id"))\n'
        '    cur.execute("SELECT * FROM t WHERE id = %d" % uid)\n',
    )
    assert body["findings"] == []
    assert body["suppressed"] == 1, "a sanitised flow must not vanish silently"


# -- history and statistics ------------------------------------------------

def test_scan_is_retrievable_by_id(client):
    body = scan(client, VULNERABLE_PY)
    fetched = client.get(f"/api/v1/scan/{body['scan_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["scan_id"] == body["scan_id"]


def test_unknown_scan_id_is_a_404(client):
    assert client.get("/api/v1/scan/does-not-exist").status_code == 404


def test_history_lists_recent_scans_newest_first(client):
    scan(client, VULNERABLE_PY, path="first.py")
    second = scan(client, VULNERABLE_PY, path="second.py")
    history = client.get("/api/v1/history").json()["scans"]
    assert len(history) == 2
    assert history[0]["scan_id"] == second["scan_id"]
    assert history[0]["file_path"] == "second.py"
    assert history[0]["by_severity"]["critical"] == 1


def test_stats_reflect_completed_scans(client):
    assert client.get("/api/v1/stats").json()["total_scans"] == 0
    scan(client, VULNERABLE_PY)
    stats = client.get("/api/v1/stats").json()
    assert stats["total_scans"] == 1
    assert stats["vulnerabilities_found"] == 1
    assert stats["by_severity"]["critical"] == 1
    assert stats["by_cwe"]["CWE-89"] == 1
    assert stats["lines_scanned"] == len(VULNERABLE_PY.splitlines())
    assert stats["engine"] == "taint-ast"


def test_history_limit_is_bounded(client):
    scan(client, VULNERABLE_PY)
    assert len(client.get("/api/v1/history?limit=1000").json()["scans"]) <= 100


# -- downstream generators still accept engine findings --------------------

def test_fingerprint_endpoint_accepts_a_finding_payload(client):
    body = scan(client, VULNERABLE_PY)
    response = client.post(
        "/api/v1/attack-fingerprints",
        json={"findings": body["findings"], "code": VULNERABLE_PY},
    )
    assert response.status_code == 200, response.text
    assert response.json()["fingerprints"]


def test_remediation_endpoint_accepts_a_finding_payload(client):
    body = scan(client, VULNERABLE_PY)
    response = client.post(
        "/api/v1/fix/suggest",
        json={"findings": body["findings"], "code": VULNERABLE_PY},
    )
    assert response.status_code == 200, response.text


def test_test_generation_endpoint_accepts_a_finding_payload(client):
    body = scan(client, VULNERABLE_PY)
    response = client.post(
        "/api/v1/tests/generate",
        json={"findings": body["findings"], "code": VULNERABLE_PY},
    )
    assert response.status_code == 200, response.text


def test_findings_endpoint_spans_scans_not_just_the_latest(client):
    """The dashboard counts open findings; a clean last scan must not zero it.

    Keying the findings panel off the most recent scan produced a visible
    contradiction -- a header reporting three open findings above a panel
    reporting none, because the newest scan happened to be clean. This
    endpoint is what removes it, so the behaviour is pinned here.
    """
    dirty = client.post("/api/v1/scan", json={
        "code": (
            "from flask import request\n"
            "import sqlite3\n"
            "def f():\n"
            "    uid = request.args.get('id')\n"
            "    return sqlite3.connect('d').cursor().execute('SELECT ' + uid)\n"
        ),
        "language": "python",
        "file_path": "dirty.py",
    })
    assert dirty.status_code == 200
    assert dirty.json()["findings"], "fixture should produce a finding"

    clean = client.post("/api/v1/scan", json={
        "code": "def add(a, b):\n    return a + b\n",
        "language": "python",
        "file_path": "clean.py",
    })
    assert clean.status_code == 200
    assert clean.json()["findings"] == [], "fixture should be clean"

    response = client.get("/api/v1/findings")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] >= 1, (
        "findings from an earlier scan must survive a later clean scan"
    )
    assert any(f["file_path"] == "dirty.py" for f in body["findings"])
    # Every finding is traceable back to the scan that produced it.
    assert all(f.get("scan_id") for f in body["findings"])


def test_findings_endpoint_caps_its_result(client):
    response = client.get("/api/v1/findings?limit=1")
    assert response.status_code == 200
    assert len(response.json()["findings"]) <= 1
