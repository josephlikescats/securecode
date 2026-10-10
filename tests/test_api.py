"""Tests for SecureCode AI API"""

import pytest
from fastapi.testclient import TestClient
from src.api.main import app


class TestAPI:
    """Tests for API endpoints."""
    
    @pytest.fixture
    def client(self):
        """Create test client."""
        return TestClient(app)
    
    def test_root_endpoint(self, client):
        """Test root endpoint."""
        response = client.get("/")
        assert response.status_code == 200
        assert "message" in response.json()
    
    def test_health_check(self, client):
        """Test health check endpoint."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data
    
    def test_scan_endpoint(self, client):
        """Test scan endpoint."""
        response = client.post("/api/v1/scan", json={
            "code": "def get_user(user_id):\n    query = f'SELECT * FROM users WHERE id = {user_id}'\n    return db.execute(query)",
            "language": "python"
        })
        assert response.status_code == 200
        data = response.json()
        assert "scan_id" in data
        assert "findings" in data
        assert "has_issues" in data
    
    def test_scan_with_command_injection(self, client):
        """Test scan with command injection."""
        response = client.post("/api/v1/scan", json={
            "code": "import os\nos.system(user_input)",
            "language": "python"
        })
        assert response.status_code == 200
        data = response.json()
        assert data["has_issues"] is True
        assert len(data["fingerprints"]) == len(data["findings"])
        fingerprint = data["fingerprints"][0]
        assert fingerprint["finding_id"] == data["findings"][0]["id"]
        assert fingerprint["security_invariant"]
        assert fingerprint["malicious_inputs"]

    def test_scan_fingerprint_accepts_patch_context(self, client):
        original = "import os\nos.system(user_input)"
        patched = "import subprocess\nsubprocess.run([user_input], shell=False)"
        response = client.post("/api/v1/scan", json={
            "code": patched,
            "language": "python",
            "file_path": "runner.py",
            "original_code": original,
            "patched_code": patched,
        })

        assert response.status_code == 200
        data = response.json()
        assert len(data["fingerprints"]) == len(data["findings"])
        assert all(
            fingerprint["patch_diff_signature"].startswith("sha256:")
            for fingerprint in data["fingerprints"]
        )

    def test_attack_fingerprint_endpoint_accepts_patch_context(self, client):
        response = client.post("/api/v1/attack-fingerprints", json={
            "findings": [{
                "id": "cmd_1",
                "category": "injection",
                "severity": "high",
                "title": "Command Injection Vulnerability",
                "description": "Shell command uses untrusted input.",
                "code_snippet": "os.system(user_input)",
                "line_number": 2,
            }],
            "file_path": "runner.py",
            "original_code": "import os\nos.system(user_input)",
            "patched_code": "import subprocess\nsubprocess.run([user_input], shell=False)",
        })

        assert response.status_code == 200
        fingerprint = response.json()["fingerprints"][0]
        assert fingerprint["patch_diff_signature"].startswith("sha256:")
        assert fingerprint["expected_pre_patch_behavior"].startswith("A malicious")
    
    def test_scan_with_hardcoded_secret(self, client):
        """Test scan with hardcoded secret."""
        response = client.post("/api/v1/scan", json={
            "code": 'API_KEY = "sk-1234567890abcdef"',
            "language": "python"
        })
        assert response.status_code == 200
        data = response.json()
        assert data["has_issues"] is True
    
    def test_scan_safe_code(self, client):
        """Test scan with safe code."""
        response = client.post("/api/v1/scan", json={
            "code": "def get_user(user_id):\n    return db.query('SELECT * FROM users WHERE id = %s', (user_id,))",
            "language": "python"
        })
        assert response.status_code == 200
    
    def test_batch_scan(self, client):
        """Test batch scan endpoint."""
        response = client.post("/api/v1/scan/batch", json={
            "files": [
                {"code": "import os\nos.system(user_input)", "language": "python", "file_path": "test1.py"},
                {"code": "def test():\n    pass", "language": "python", "file_path": "test2.py"}
            ]
        })
        assert response.status_code == 200
        data = response.json()
        assert "results" in data
        assert data["total_files"] == 2
    
    def test_test_generation(self, client):
        """Test test generation endpoint."""
        response = client.post("/api/v1/tests/generate", json={
            "findings": [
                {
                    "id": "test_1",
                    "category": "injection",
                    "severity": "high",
                    "title": "SQL Injection",
                    "description": "SQL injection vulnerability",
                    "code_snippet": "query = f'SELECT * FROM users WHERE id = {user_id}'",
                    "line_number": 1,
                    "cwe_id": "CWE-89"
                }
            ],
            "language": "python"
        })
        assert response.status_code == 200
        data = response.json()
        assert "tests" in data
        assert data["count"] > 0
    
    def test_remediation_suggestion_requires_the_source(self, client):
        """A fix is generated from the code; without it only a template exists.

        The endpoint used to accept findings alone and answer with a canned
        snippet naming variables from no real file. Requiring the source is
        what makes the suggestion about the caller's code.
        """
        response = client.post("/api/v1/fix/suggest", json={
            "findings": [{"id": "test_1", "severity": "high", "title": "SQL Injection"}],
        })
        assert response.status_code == 422
        assert "code is required" in response.json()["detail"]

    def test_remediation_suggestion_rewrites_the_real_code(self, client):
        """The suggestion must rewrite the caller's own code."""
        code = "\n".join(['from flask import request', 'import sqlite3', 'def get_user():', "    uid = request.args.get('id')", "    conn = sqlite3.connect('a.db')", "    return conn.cursor().execute('SELECT * FROM u WHERE id=' + uid)"]) + "\n"
        response = client.post("/api/v1/fix/suggest", json={
            "code": code, "language": "python", "file_path": "app.py",
        })
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["count"] >= 1
        fix = body["suggestions"][0]
        assert fix["kind"] == "rewrite"
        assert "uid" in fix["fixed_snippet"], "the fix must use the real identifier"
        assert fix["applied"] is False

    def test_stats_endpoint(self, client):
        """Test stats endpoint."""
        response = client.get("/api/v1/stats")
        assert response.status_code == 200
        data = response.json()
        assert "total_scans" in data
        assert "vulnerabilities_found" in data
    
    def test_get_scan_by_id(self, client):
        """An unknown scan id is a 404.

        This previously returned 200 with a placeholder message, which made a
        missing scan indistinguishable from a completed one.
        """
        response = client.get("/api/v1/scan/test-123")
        assert response.status_code == 404
        assert "Unknown scan id" in response.json()["detail"]
    
    def test_get_test_by_id(self, client):
        """Test get test by ID."""
        response = client.get("/api/v1/tests/test-123")
        assert response.status_code == 200
    
    def test_apply_fix_reports_that_it_is_not_implemented(self, client):
        """Applying a fix is not implemented, and must not pretend otherwise.

        This previously asserted a 200 with ``{"status": "applied"}`` from an
        endpoint that wrote nothing anywhere. The test passed and the feature
        did not exist, which is the failure mode the assertion should have
        been guarding against.
        """
        response = client.post("/api/v1/fix/apply", json={"fix_id": "fix-123"})
        assert response.status_code == 501
        detail = response.json()["detail"]
        assert detail["status"] == "not_implemented"
        assert "not implemented" in detail["message"].lower()

    def test_fix_history_says_why_it_is_empty(self, client):
        """An empty list must be distinguishable from an absent feature."""
        response = client.get("/api/v1/fix/history")
        assert response.status_code == 200
        body = response.json()
        assert body["fixes"] == []
        assert body["status"] == "not_implemented"